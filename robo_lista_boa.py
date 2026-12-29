# Robo da lista boa do Andromeda. Roda no GitHub, NAO usa a chave privada.
# Le o catalogo do winget (pasta repo) e cria andromeda_good.txt SEM assinatura.
import collections, datetime, os, re, subprocess, sys

REPO = sys.argv[1] if len(sys.argv) > 1 else 'repo'
SAIDA = 'saida'
MINIMO = 20000          # se vier menos que isso, algo quebrou: para com erro
VERSOES = 5             # quantas versoes novas guardar de cada programa

# Hashes conferidos a mao (acrescente novos aqui)
MANUAIS = [
    ('0bddcbb0d3a739a54a9e89341b4543b2df8c01ce3f93e76f6adf2388b1c59468', 'Inno Setup 7 - Setup.e32'),
    ('db68b336a2fdebd91850880ab51d7dd3b7a2e9e161be19e8f568a6802ad43a73', 'Inno Setup 7 - Setup.e64'),
    ('a7ecaaf4414e4b37c4fb8c52e5afc2f38dbcfd8cfe581966e10133c769377cfa', 'Inno Setup 7 - SetupCustomStyle.e32'),
    ('365c27c84ca49f23709e72768001ccdb27d25894a6566159e52df715c88edd51', 'Inno Setup 7 - SetupCustomStyle.e64'),
]
# Hashes que NUNCA podem entrar (EICAR e testes do Andromeda)
PROIBIDOS = {
    '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    'bb96f16126464e58a1fe8554e1a34c720122e6c8b0216fe6d9a408a9f4bd6edb',
    '1e3c7c3b8d88e78f431546d9d58b2a20a0eb01cdfbcffd8cb0fe35dc513b1bf9',
}
RISCO = re.compile(r'''hack|crack|keygen|exploit|payload|mimikatz|xmrig|miner|cheat|inject|keylog|stealer|spoof|bypass
|kms|activator|nirsoft|nmap|ncat|netcat|masscan|metasploit|hashcat|johntheripper|openwall|ngrok|frp|chisel|tunnel|psexec
|sysinternals|processhacker|systeminformer|anydesk|teamviewer|rustdesk|ammyy|ultraviewer|supremo|screenconnect
|connectwise|splashtop|remoteutilities|aeroadmin|dwservice|dwagent|meshagent|meshcentral|atera|radmin|vnc|netsupport
|hoptodesk|iperius|logmein|gotoassist|getscreen|zohoassist|parsec|remotepc|simplehelp|pdq|action1|ninjarmm|tacticalrmm
|syncro|kaseya|autohotkey|autoit|defendercontrol|dcontrol|debloat''', re.I | re.X)

RX_HASH = re.compile(rb'^\s*-?\s*InstallerSha256:\s*[\'"]?([0-9A-Fa-f]{64})', re.M)
RX_URL = re.compile(rb'^\s*-?\s*InstallerUrl:\s*[\'"]?(\S+)', re.M)
RX_ID = re.compile(rb'^PackageIdentifier:\s*[\'"]?([^\s\'"]+)', re.M)
RX_VER = re.compile(rb'^PackageVersion:\s*[\'"]?([^\r\n\'"]+)', re.M)

def chave_versao(v):
    return [(1, int(t), '') if t.isdigit() else (0, 0, t) for t in re.findall(r'\d+|[a-z]+', v.lower())]

def ler_catalogo():
    ls = subprocess.run(['git', '-C', REPO, 'ls-tree', '-r', 'HEAD', 'manifests'], capture_output=True, text=True, check=True)
    ids = []
    for linha in ls.stdout.splitlines():
        meta, caminho = linha.split('\t')
        if caminho.endswith('.yaml') and '.locale.' not in caminho: ids.append(meta.split()[2])
    os.makedirs(SAIDA, exist_ok=True)
    with open('ids.tmp', 'w') as f: f.write('\n'.join(ids) + '\n')
    dados = []
    with open('ids.tmp') as entrada:
        p = subprocess.Popen(['git', '-C', REPO, 'cat-file', '--batch'], stdin=entrada, stdout=subprocess.PIPE, bufsize=1 << 20)
        for _ in ids:
            tam = int(p.stdout.readline().split()[2])
            b = p.stdout.read(tam + 1)
            hs, us, i, v = RX_HASH.findall(b), RX_URL.findall(b), RX_ID.search(b), RX_VER.search(b)
            if not hs or not i or not v or len(hs) != len(us): continue
            for h, u in zip(hs, us):
                dados.append((h.decode().lower(), i.group(1).decode('utf8', 'replace'),
                              v.group(1).decode('utf8', 'replace').strip(), u.decode('utf8', 'replace')))
        p.wait()
    os.remove('ids.tmp')
    return dados

def main():
    dados = ler_catalogo()
    versoes, donos, cortes, ok = collections.defaultdict(set), collections.defaultdict(set), collections.Counter(), {}
    for h, i, v, u in dados: versoes[i].add(v); donos[h].add(i)
    novas = {i: set(sorted(s, key=chave_versao)[-VERSOES:]) for i, s in versoes.items()}
    for h, i, v, u in dados:
        u = u.strip('\'"').split('#')[0].split('?')[0].lower()
        if h in PROIBIDOS: cortes['PROIBIDO (verifique!)'] += 1
        elif not u.startswith('https://'): cortes['endereco sem https'] += 1
        elif not u.endswith(('.exe', '.msi')): cortes['nao e exe/msi'] += 1
        elif RISCO.search(i): cortes['ferramenta de risco'] += 1
        elif len(versoes[i]) < 3: cortes['programa com menos de 3 versoes'] += 1
        elif v not in novas[i]: cortes['versao antiga'] += 1
        elif len(donos[h]) > 1: cortes['mesmo hash em 2 programas'] += 1
        else: ok[h] = re.sub(r'[^\x20-\x7e]|\|', '', i)[:60]
    for h, _ in MANUAIS: ok.pop(h, None)
    total = len(ok) + len(MANUAIS)
    if total < MINIMO: sys.exit(f'ERRO: so {total} hashes. O catalogo mudou de formato? Nada foi gerado.')
    versao = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')
    linhas = [f'# version: {versao}'] + [f'BOM|{h}|{n}' for h, n in MANUAIS]
    linhas += [f'BOM|{h}|{n}' for h, n in sorted(ok.items(), key=lambda x: (x[1].lower(), x[0]))]
    with open(os.path.join(SAIDA, 'andromeda_good.txt'), 'w', newline='\r\n') as f: f.write('\n'.join(linhas) + '\n')

    resumo = [f'## Lista boa {versao}', f'- Hashes: **{total}**', f'- Programas: **{len(set(ok.values()))}**']
    if os.path.exists('andromeda_good.txt'):
        velha = {l.split('|')[1] for l in open('andromeda_good.txt') if l.startswith('BOM|')}
        nova = set(ok) | {h for h, _ in MANUAIS}
        resumo += [f'- Entraram: {len(nova - velha)}', f'- Sairam: {len(velha - nova)}']
    resumo += [f'- Cortados, {k}: {n}' for k, n in cortes.most_common()]
    texto = '\n'.join(resumo) + '\n'
    print(texto)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as f: f.write(texto)

main()
