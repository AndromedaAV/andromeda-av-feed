# Robo da lista de virus do Andromeda. Roda no GitHub, NAO usa a chave privada.
# Junta impressoes (SHA-256) de fontes cuja licenca permite uso comercial e cria andromeda_feed.txt SEM assinatura.
# Fontes: ESET malware-ioc (BSD 2-Clause), Volexity threat-intel (BSD 2-Clause), Neo23x0 signature-base (DRL 1.1)
import collections, csv, datetime, glob, os, re, subprocess, sys

FONTES = sys.argv[1] if len(sys.argv) > 1 else 'fontes'
SAIDA = 'saida'
MINIMO = 6000           # se vier menos que isso, algo quebrou: para com erro
VAZIO = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
EICAR = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
# Hashes que se mostraram alarme falso: acrescente aqui e eles nunca mais entram
NUNCA = {VAZIO}

RX256 = re.compile(r'(?<![0-9A-Fa-f])([0-9A-Fa-f]{64})(?![0-9A-Fa-f])')
RX1 = re.compile(r'(?<![0-9A-Fa-f])([0-9A-Fa-f]{40})(?![0-9A-Fa-f])')
# Programa legitimo ou ferramenta de uso duplo citada no relatorio: nao e virus, isolar seria alarme falso
LEGITIMO = re.compile(r'vuln(erable)?[ _-]?driver|riskware|risktool|hack[ ]?tool|clean file|\|\s*clean\s*\||potentially unsafe|loldrivers'
                      r'|\bbenign\b|not malicious|legit(imate)?\b(?!.*(trojan|malicious|contains|backdoor))|abused legit'
                      r'|revocation list|uninstaller|reverse proxy|microsocks|dbgview|psexec|\bnmap|netcat|\bncat|\bnc(64)?\.exe|sysinternals|procdump|teamviewer|anydesk|winpcap|\b7z|\brar\.exe|winrar|dual[- ]use', re.I)
MALICIOSO = re.compile(r'- malicious -', re.I)

lista, cortes = {}, collections.Counter()

def limpa(t):
    return re.sub(r'\s+', ' ', re.sub(r'[^\x20-\x7e]|\|', ' ', t)).strip()

def junta(h, nome, fonte):
    h = h.lower()
    if h in NUNCA: cortes['proibido'] += 1
    elif h in lista: cortes['repetido entre as fontes'] += 1
    else: lista[h] = f'Malware.{limpa(nome)[:50].strip(" -.") or "Conhecido"} ({fonte})'

def le(p):
    with open(p, encoding='utf-8-sig', errors='replace') as f: return f.read()

def eset():
    raiz = os.path.join(FONTES, 'eset')
    for p in sorted(glob.glob(raiz + '/**/samples.sha256', recursive=True)):
        pasta = os.path.dirname(p)
        partes = os.path.relpath(pasta, raiz).split(os.sep)
        h256 = [x.strip() for x in le(p).splitlines() if x.strip()]
        h1 = [x.strip().lower() for x in le(pasta + '/samples.sha1').splitlines() if x.strip()] if os.path.exists(pasta + '/samples.sha1') else []
        ruins = set()
        for d in {pasta, os.path.join(raiz, partes[0])}:
            for r in glob.glob(d + '/README*'):
                for linha in le(r).splitlines():
                    if LEGITIMO.search(linha): ruins.update(x.lower() for x in RX1.findall(linha) + RX256.findall(linha))
        alinhado = len(h1) == len(h256)     # a linha N do .sha1 e a linha N do .sha256 sao o mesmo arquivo
        if not alinhado and ruins & set(h1): cortes['ESET: pasta sem como separar os legitimos'] += len(h256); continue
        for i, h in enumerate(h256):
            if not RX256.fullmatch(h): continue
            if h.lower() in ruins or (alinhado and h1[i] in ruins): cortes['programa legitimo ou de uso duplo'] += 1
            else: junta(h, partes[0].replace('_', ' ').title().replace(' ', ''), 'ESET')

def volexity():
    for p in sorted(glob.glob(os.path.join(FONTES, 'volexity') + '/**/*.csv', recursive=True)):
        for linha in csv.reader(le(p).splitlines()):
            campos = [c.strip() for c in linha]
            hs = [c for c in campos if RX256.fullmatch(c)]
            if len(hs) != 1: continue
            texto = ' '.join(c for c in campos if c != hs[0])
            if LEGITIMO.search(texto): cortes['programa legitimo ou de uso duplo'] += 1; continue
            m = re.search(r'\b(UTA\d+|APT\d+|[A-Z]{5,}[A-Z0-9]*|[A-Z][a-z]+[A-Z][A-Za-z]+)\b', texto)
            junta(hs[0], m.group(1) if m else 'Espionagem', 'Volexity')

def signature_base():
    raiz = os.path.join(FONTES, 'signature-base')
    for linha in le(raiz + '/iocs/hash-iocs.txt').splitlines():
        if linha.startswith('#'): continue
        c = linha.split(';')
        if len(c) < 2 or not RX256.fullmatch(c[0].strip()): continue
        nota, texto = 100, ';'.join(c[1:])
        if c[1].strip().isdigit() and len(c) > 2: nota, texto = int(c[1]), ';'.join(c[2:])
        if nota < 75: cortes['nota baixa (pode ser legitimo)'] += 1; continue
        if LEGITIMO.search(texto) and not MALICIOSO.search(texto): cortes['programa legitimo ou de uso duplo'] += 1; continue
        junta(c[0].strip(), re.split(r'\s+-\s+|\s*https?://|\s*http', texto)[0], 'Signature-Base')

def catalogo_bom():
    """Impressoes de programas bons: a nossa lista boa e TODO o catalogo do winget."""
    bons = {l.split('|')[1].lower() for l in le('andromeda_good.txt').splitlines() if l.startswith('BOM|')} if os.path.exists('andromeda_good.txt') else set()
    if len(bons) < 20000: sys.exit('ERRO: andromeda_good.txt nao encontrado ou pequeno. Sem ele nao da para conferir alarme falso.')
    repo = os.path.join(FONTES, 'winget')
    r = subprocess.run(['git', '-C', repo, 'grep', '-hiE', r'InstallerSha256: *.?[0-9a-f]{64}', 'HEAD', '--', 'manifests'], capture_output=True, text=True, errors='replace')
    w = {x.lower() for x in RX256.findall(r.stdout)}
    if len(w) < 100000: sys.exit(f'ERRO: o catalogo do winget veio com so {len(w)} impressoes.')
    return bons | w

def main():
    eset(); volexity(); signature_base()
    for h in set(lista) & catalogo_bom(): cortes[f'ESTA NA LISTA BOA: {lista.pop(h)}'] += 1
    por_fonte = collections.Counter(re.search(r'\(([^()]+)\)$', n).group(1) for n in lista.values())
    for f, minimo in (('ESET', 4000), ('Volexity', 200), ('Signature-Base', 700)):
        if por_fonte[f] < minimo: sys.exit(f'ERRO: {f} trouxe so {por_fonte[f]}. A fonte mudou de formato? Nada foi gerado.')
    # mantem o que foi posto a mao na lista que esta no ar
    velha, versao_velha, manuais = set(), 0, {EICAR: 'EICAR-Test-File'}
    if os.path.exists('andromeda_feed.txt'):
        for l in le('andromeda_feed.txt').splitlines():
            m = re.match(r'#\s*version:\s*(\d+)', l)
            if m: versao_velha = int(m.group(1))
            m = re.match(r'([0-9A-Fa-f]{64})\s*(?:\|(.*))?$', l.strip())
            if not m: continue
            velha.add(m.group(1).lower())
            if not re.search(r'\((ESET|Volexity|Signature-Base)\)$', m.group(2) or ''): manuais[m.group(1).lower()] = limpa(m.group(2) or 'Malware')[:80]
    for h in manuais: lista.pop(h, None)
    total = len(lista) + len(manuais)
    if total < MINIMO: sys.exit(f'ERRO: so {total} impressoes. Nada foi gerado.')
    versao = max(int(datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')), versao_velha + 1)
    linhas = [f'# version: {versao}',
              '# Creditos: ESET malware-ioc (BSD 2-Clause) https://github.com/eset/malware-ioc',
              '# Creditos: Volexity threat-intel (BSD 2-Clause) https://github.com/volexity/threat-intel',
              '# Creditos: Florian Roth e colaboradores, signature-base (Detection Rule License 1.1) https://github.com/Neo23x0/signature-base',
              '# Textos completos das licencas: LICENCAS_LISTAS.txt']
    linhas += [f'{h}|{n}' for h, n in sorted(manuais.items())]
    linhas += [f'{h}|{n}' for h, n in sorted(lista.items(), key=lambda x: (x[1].lower(), x[0]))]
    os.makedirs(SAIDA, exist_ok=True)
    with open(SAIDA + '/andromeda_feed.txt', 'w', newline='\r\n', encoding='ascii') as f: f.write('\n'.join(linhas) + '\n')
    with open(SAIDA + '/LICENCAS_LISTAS.txt', 'w', newline='\r\n', encoding='utf-8') as f:
        f.write('O Andromeda usa listas de impressoes de virus publicadas por estes projetos.\nEles nao participam do Andromeda nem o recomendam.\n')
        for pasta, nome in (('eset', 'ESET malware-ioc - https://github.com/eset/malware-ioc'),
                            ('volexity', 'Volexity threat-intel - https://github.com/volexity/threat-intel'),
                            ('signature-base', 'Neo23x0 signature-base - https://github.com/Neo23x0/signature-base')):
            f.write(f'\n{"=" * 78}\n{nome}\n{"=" * 78}\n\n' + le(glob.glob(f'{FONTES}/{pasta}/LICENSE*')[0]).strip() + '\n')
    nova = set(lista) | set(manuais)
    resumo = [f'## Lista de virus {versao}', f'- Impressoes: **{total}**'] + [f'- {k}: {n}' for k, n in por_fonte.most_common()]
    resumo += [f'- Postas a mao: {len(manuais)}', f'- Entraram: {len(nova - velha)}', f'- Sairam: {len(velha - nova)}']
    resumo += [f'- Cortados, {k}: {n}' for k, n in cortes.most_common()]
    texto = '\n'.join(resumo) + '\n'
    print(texto)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as f: f.write(texto)

main()
