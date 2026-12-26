# hwwatch

[![CI](https://github.com/overclockerr/hwwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/overclockerr/hwwatch/actions/workflows/ci.yml)
[![Licença: MIT + GPL-2.0](https://img.shields.io/badge/license-MIT%20%2B%20GPL--2.0-blue)](#licença)

**Monitor de eventos de hardware, kernel e sistema operacional para Linux, feito com eBPF.**

O hwwatch se conecta a cerca de 60 tracepoints e funções do kernel e transforma o que vê em alertas claros e sem repetição. Cobre erros de máquina (MCE), erros PCIe/AER, avisos SMART de NVMe, erros de E/S em disco, travamentos de GPU, cabo de rede desconectado, hotplug USB, processos que travam, o OOM killer, avisos do kernel, erros de sistema de arquivos e mais. Os alertas vão para o terminal, o journal do systemd, um log em JSON e notificações no desktop.

🇺🇸 [Read in English](README.md)

```
21:42:07.113 AVISO    [hotplug] usb 3-2 046d:082d Dispositivo USB conectado: Logitech, Inc. HD Pro Webcam C920 | velocidade 480 Mb/s
21:43:15.902 ALERTA   [network] eno1 Link de rede CAIU (cabo/porta/negociação)
21:44:02.448 CRÍTICO  [disk] sdb Erro de E/S em disco: erro de MÍDIA durante leitura | setor 4660, 512 bytes
21:45:30.010 ALERTA   [process] firefox[48213] Processo firefox travou: SIGSEGV (falha de segmentação) | uid 1000, endereço 0x10, /usr/lib/firefox/firefox
21:46:11.774 CRÍTICO  [memory] chrome[51022] SEM MEMÓRIA: o kernel matou chrome | Out of memory, uso ≈ 6144 MiB, uid 1000
```
<sub>Exemplo de saída.</sub>

No terminal e nas notificações do desktop, as mensagens saem em português automaticamente quando `LANG` começa com `pt` (por exemplo `pt_BR.UTF-8`), ou com `-lang pt`. Logs, saída JSON e o journal do systemd ficam sempre em inglês.

## O que é monitorado

A tabela completa de hooks está no [README em inglês](README.md#what-it-monitors). Em resumo:

- **Hardware:** MCE com decodificação dos bancos SMCA da AMD, ECC/EDAC, erros de firmware (APEI), páginas de RAM com defeito, PCIe (AER, link, hotplug), IOMMU, NVMe (SMART, erros, timeouts, reset), qualquer disco (erros de E/S), SATA/SCSI, GPU amdgpu (travamento e reset), rede (cabo, timeout de transmissão), hotplug de qualquer subsistema (USB com fabricante e produto, discos, monitores, PCI), falhas de driver, térmico, ACPI, áudio, suspensão, NMIs, tempestades de interrupção.
- **Qualquer erro de driver:** tudo que um driver relata com `dev_err()`, `pci_err()`, `netdev_err()` ou `pr_err()`. É a rede de segurança para falhas que nenhum tracepoint específico cobre.
- **Software e SO:** processos que travam (SIGSEGV, SIGBUS, SIGABRT...), OOM killer, WARN_ON/Oops/hung task do kernel, lockups e RCU stalls, kernel tainted, erros de ext4 e journal abortado, montagens e remontagem somente leitura, ajustes de relógio, carga de módulos.
- **Amostrado no userspace:** serviços systemd com falha (sistema e usuário), disco cheio, pressão de memória/E/S (PSI), temperatura, alarmes de sensor e ventoinhas paradas.

## Severidades

| | Terminal / journal | Notificação no desktop (padrão `-notify notice`) |
|---|---|---|
| `info` | sim | não: interfaces USB, uevents secundários, `dev_warn` |
| `notice` (AVISO) | sim | sim: dispositivo conectado/removido, monitor, link ativo, suspensão |
| `warning` (ALERTA) | sim | sim: erro corrigido, link caiu, temperatura alta, `dev_err` |
| `critical` (CRÍTICO) | sim | sim, urgência crítica: erro não corrigido, erro de mídia, GPU travada |

Alertas `warning`/`critical` repetidos em 10 s são agrupados ("repetiu N×"). Eventos `info` repetidos do mesmo dispositivo ou porta (como a GPU mudando a velocidade do link PCIe para economizar energia) também: os primeiros aparecem e depois vem um resumo com o estado mais recente, após 1 minuto e em intervalos crescentes de até 15 minutos. As notificações são limitadas a 8 a cada 30 s; o excesso fica só no log. Dispositivos virtuais (veth do Docker, loop...) ficam ocultos, a menos que você use `-virtual`.

## Requisitos

- Linux **x86-64** com **BTF** (`/sys/kernel/btf/vmlinux`). Arch, Fedora, Ubuntu ≥ 20.10, Debian ≥ 11, RHEL/Rocky ≥ 8.2 e openSUSE já trazem.
- **Kernel 6.1 ou mais novo** para todos os recursos de eBPF usados. Kernels a partir do 5.8 funcionam parcialmente (veja [Compatibilidade](#compatibilidade)).
- **root** (ou `CAP_BPF`, `CAP_PERFMON` e `CAP_SYS_ADMIN`), e lockdown do kernel diferente de `confidentiality`.
- Opcional: `notify-send` e um servidor de notificações para alertas no desktop; systemd para o monitor de serviços.

## Instalação

**Binário do release** (estático, sem dependências):

```sh
curl -LO https://github.com/overclockerr/hwwatch/releases/latest/download/hwwatch-<versão>-linux-amd64.tar.gz
tar xzf hwwatch-*-linux-amd64.tar.gz && cd hwwatch-*-linux-amd64
sudo install -m755 hwwatch /usr/local/bin/
```

**Com Go** (≥ 1.26; o objeto eBPF compilado está no repositório, então não precisa de clang):

```sh
go install github.com/overclockerr/hwwatch@latest
```

**A partir do código** (precisa de clang e dos headers da libbpf):

```sh
git clone https://github.com/overclockerr/hwwatch && cd hwwatch
make
```

## Uso

```sh
hwwatch -check          # sem root: este kernel tem todos os alvos dos hooks?
sudo hwwatch            # roda em primeiro plano
sudo hwwatch -probe     # carrega e anexa todos os hooks, mostra o resultado e sai
```

| Opção | Padrão | |
|---|---|---|
| `-min` | `info` | severidade mínima exibida: `info`, `notice`, `warn`, `crit` |
| `-notify` | `notice` | severidade mínima para notificação no desktop, ou `off` |
| `-json` | | um objeto JSON por linha na saída |
| `-log ARQUIVO` | | também grava as linhas JSON em ARQUIVO |
| `-web ENDEREÇO` | desligado | serve a interface web em ENDEREÇO, ex.: `127.0.0.1:9090` |
| `-log-max-mb N` | `50` | renomeia ARQUIVO para `ARQUIVO.1` ao atingir esse tamanho em MiB; `0` desativa |
| `-web-history N` | `1000` | alertas recentes mantidos para a interface web |
| `-lang` | `auto` | idioma do terminal e das notificações: `en`, `pt` ou `auto` (pelo `LANG`) |
| `-virtual` | | inclui dispositivos virtuais |
| `-interval` | `5s` | intervalo de leitura de sensores, IRQs e estado do SO |
| `-irq-storm` | `100000` | interrupções/s numa única IRQ que configuram tempestade |
| `-disk-warn`, `-disk-crit` | `90`, `97` | limiares de uso de disco em % |
| `-no-sensors`, `-no-os` | | desativa a leitura de hwmon / do estado do SO |
| `-v` | | lista todos os hooks anexados na inicialização |
| `-version` | | mostra a versão |

### Como serviço do systemd

```sh
sudo make install
sudo systemctl daemon-reload && sudo systemctl enable --now hwwatch
journalctl -u hwwatch -f      # a prioridade no journal segue a severidade
xdg-open http://localhost:9090/   # interface web, iniciada pelo serviço
```

Rodando como root, as notificações são entregues a cada sessão gráfica encontrada em `/run/user/*/bus`, com o `notify-send` executado com as credenciais daquele usuário. As notificações seguem o idioma de `/etc/locale.conf`; o que vai para o journal fica em inglês.

### Interface web

No diretório do código, `make web` compila o hwwatch e inicia o monitor com a interface web em primeiro plano, sem systemd e sem instalar nada (Ctrl+C encerra). Opções: `make web WEB_ADDR=127.0.0.1:8080 ARGS="-notify off"`. Se o serviço do systemd estiver rodando, ele já ocupa a porta 9090: pare o serviço ou escolha outra porta. Sem o make:

```sh
sudo hwwatch -web 127.0.0.1:9090 -log /var/log/hwwatch.jsonl
```

Abra <http://localhost:9090/> para acompanhar os alertas ao vivo: contadores por severidade (clique para filtrar), busca, filtro por categoria, agrupamento por porta/dispositivo, evento ou alerta (clique no grupo para expandir), botão de pausa e seletor de tema claro/escuro/sistema (lembrado pelo navegador). Novos alertas chegam na hora via Server-Sent Events, e a página se atualiza sozinha após uma reconexão ou um reinício do daemon. Com `-log`, o histórico é pré-carregado do final desse arquivo. A página fica sempre em inglês, como o log, o JSON e o journal.

Tudo (servidor Gin, página, CSS do Tailwind e a fonte Inter) é compilado dentro do binário: sem CDN, funciona offline. Não há autenticação, então mantenha em `127.0.0.1` (requisições para outros nomes de host são recusadas, o que bloqueia DNS rebinding) e acesse remotamente por túnel SSH: `ssh -L 9090:localhost:9090 host`. O serviço do systemd já a inicia em `127.0.0.1:9090`; para mudar o endereço ou desligá-la, edite o `-web` no `ExecStart` com `sudo systemctl edit --full hwwatch`.

Depois de mudar classes em `web/templates` ou `web/static/app.js`, gere o CSS de novo com `make css` (precisa de Node/npm; o `web/static/app.css` gerado fica no repositório).

### Saída JSON

A saída JSON, o arquivo do `-log` e tudo que vai para o journal do systemd ficam sempre em inglês, independentemente do `-lang`, para que os logs possam ser buscados e processados do mesmo jeito em qualquer máquina. O `-lang` afeta apenas o terminal interativo e as notificações do desktop.

## Como funciona

- **Uma coleção por programa.** Cada programa eBPF é carregado e anexado sozinho, compartilhando apenas os mapas. Se uma atualização do kernel renomear uma função, só aquele hook é perdido; a inicialização mostra quais e por quê, incluindo o motivo dado pelo verificador.
- **CO-RE sem vmlinux.h.** O código C declara apenas os campos que lê; os offsets são corrigidos na carga a partir do BTF do kernel em execução.
- **Validação sem root.** `hwwatch -check` resolve cada alvo *e* cada relocação CO-RE contra `/sys/kernel/btf`, então incompatibilidades aparecem antes de qualquer coisa tocar o kernel.
- **Alternativas e novas tentativas.** `kobject_uevent_env` usa um kprobe se o fentry não puder ser anexado e, em kernels que não permitem rastrear essa função, o canal netlink que o udev usa (o `-check` não detecta isso; o `-probe` mostra qual está em uso). Hooks de módulos carregados depois (ex.: `modprobe nvme`) são tentados de novo a cada 30 s; outras falhas transitórias, só algumas vezes.
- **Baixo custo.** Caminhos quentes (`nvme_complete_rq`, `irq_handler_entry`, `printk`) filtram no kernel e só emitem em caso de erro; interrupções são contadas, não enviadas uma a uma.

## Compatibilidade

| Kernel | Situação |
|---|---|
| < 5.8 | sem suporte (não há ring buffer BPF) |
| 5.8 – 5.16 | parcial: sem hooks de módulo antes do 5.11; hooks que usam `bpf_strncmp` (hotplug, suspensão, montagens) falham |
| 5.17 – 6.0 | quase completo: só o hook de ajuste de relógio falha |
| ≥ 6.1 | todos os recursos de eBPF disponíveis; cada hook depende do que o kernel expõe |

Os alvos mudam entre versões: no 6.1, por exemplo, `mce_record` recebe outra struct, `vfs_coredump` se chama `do_coredump` e `pcie_link_event` ainda não existe. Rode `hwwatch -check` na máquina para saber exatamente o que está disponível.

Desenvolvido e testado no Arch Linux, kernel 7.3, CPU AMD Zen 2, GPU AMD Radeon, SSD NVMe.

## Autoteste

`sudo make selftest` injeta falhas **simuladas**, seguras no hardware real, e confere se cada uma é detectada:

- `scsi_debug opts=2`: disco em RAM que devolve erro de mídia no setor 4660 (erro de bloco, caminho do printk, hotplug de disco);
- `mce-inject` com `flags=sw`: MCE corrigido fabricado em software, sem tocar em registradores da CPU. Aparece no `dmesg` como `[Hardware Error]`, mas é simulado;
- um shell que se mata com SIGSEGV (fica registrado no `coredumpctl`);
- imagem ext4 de 16 MiB em `/run`, montada via loop e desmontada;
- um serviço transitório do systemd que falha e depois é limpo.

## Limitações

- **Erros fatais** (MCE com contexto do processador corrompido, falta de energia, kernel panic) derrubam a máquina antes do alerta. Na AMD, o MCE pendente é registrado no boot seguinte, antes do hwwatch subir: veja `journalctl -k -b -1 | grep -i 'hardware error'`. Para panics, use kdump/pstore.
- **EDAC** precisa de memória ECC; sem ela, `mc_event` nunca dispara, e erros em RAM sem ECC não são detectáveis por software.
- A **temperatura** vem do hwmon, amostrada a cada 5 s.
- Processos mortos com `SIGKILL` por outro processo (systemd-oomd, earlyoom) não geram core dump e não aparecem como travamento.
- O alerta de montagem não mostra o diretório: na nova API de montagem o sistema de arquivos é criado antes de ser anexado a uma pasta.
- Nomes detalhados dos bancos de MCE existem só para AMD Zen (SMCA); em Intel o alerta mostra o número do banco.
- O hook de erro de sistema de arquivos cobre **ext4**; erros de btrfs e xfs chegam pela classificação de mensagens do kernel.
- Enquanto o hwwatch roda, módulos com hooks (`nvme`, `amdgpu`, `snd`) não podem ser descarregados: os trampolins BPF seguram uma referência a eles.

## Contribuindo

Veja [CONTRIBUTING.md](CONTRIBUTING.md). Relatos de bug ajudam mais com a saída de `hwwatch -check` e `sudo hwwatch -probe`.

## Licença

- Userspace (código Go): [MIT](LICENSE).
- Programa eBPF (`bpf/`): [GPL-2.0-only](LICENSES/GPL-2.0-only.txt). Ele é carregado no kernel e usa helpers exclusivos de GPL.
- Fonte Inter (`web/static/fonts/`): [SIL Open Font License 1.1](LICENSES/OFL-1.1.txt).

Cada arquivo de código tem um cabeçalho `SPDX-License-Identifier`.
