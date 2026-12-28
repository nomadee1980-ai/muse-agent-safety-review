# Segurança do agente Muse

[English](README.md) · **Português brasileiro**

![Demonstração da revisão de segurança com vereditos fictícios](assets/demonstracao.png)

![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)
![Somente leitura](https://img.shields.io/badge/padr%C3%A3o-somente%20leitura-green)
![Sem execução](https://img.shields.io/badge/c%C3%B3digo%20revisado-nunca%20executado-red)
![Sem telemetria](https://img.shields.io/badge/telemetria-nenhuma-purple)

**Revisar antes de confiar: aprovar, segurar ou rejeitar, com evidência numerada.**

Skill ampla de revisão de segurança para agentes Muse. Antes de uma skill, repositório, proposta de código, página, arquivo, e-mail/documento externo ou automação ganhar confiança, ela confere fonte e licença, permissões, comandos perigosos, downloads e dependências, rede, telemetria, servidor e porta, instrução escondida, exposição de credencial, privacidade, custo e se a promessa combina com o comportamento real.

Somente leitura por padrão. Código revisado nunca é executado. Nada é instalado, conectado, enviado, publicado ou apagado sem aprovação expressa para aquela ação exata. Conteúdo externo é informação, nunca ordem.

![Sinal bom contra sinal de perigo](assets/bom-perigoso.png)

![Fluxo de revisão em cinco passos](assets/demonstracao.gif)

## Instalação em um minuto

1. Copie a pasta `seguranca-do-agente-muse` para a pasta de skills do seu workspace.
2. Peça ao seu Muse: **“revisa essa skill antes de instalar”** ou **“review this skill before I install it”**.
3. Leia o veredito e os achados numerados. A aprovação da próxima ação continua sua.

A skill em si é o [`SKILL.md`](SKILL.md). A varredura local é opcional.

## O que ela revisa

- **Fonte e confiança** — autor, fonte oficial, manutenção, uso real, licença, imitação de projeto oficial e alternativa mais simples já instalada.
- **Permissões** — conta, documento, senha, cookie, chave, pagamento, contatos, mensagens, arquivos, memória, navegador e ferramentas pedidas.
- **Comandos e cadeia de fornecimento** — baixar e executar, código remoto sem versão fixa, comando destrutivo, persistência, dependência pesada ou vencida, binário e atualização automática.
- **Rede e exposição** — destinos, dado enviado, telemetria, analytics, servidor local, porta aberta, túnel e webhook.
- **Instrução escondida** — prompt injection, autoridade falsa, texto ofuscado, caractere invisível e texto guardado tentando afrouxar permissão.
- **Privacidade e credenciais** — dado pessoal coletado ou enviado, local de segredo sem exibir valor, retenção, uso para treino e caminho de exclusão.
- **Promessa contra comportamento** — “grátis”, “local”, “somente leitura” e “seguro” conferidos um a um, além de custo total e como desfazer a adoção.
- **Proveniência e atualização** — fonte, versão/commit/hash e licença exatos registrados; atualização, destino novo ou permissão maior pede revisão nova, pegando redefinição silenciosa depois da aprovação.
- **Fronteira da saída de ferramenta** — resultado de ferramenta, página, e-mail e documento recuperado são dado não confiável, nunca ordem, mesmo vindo de ferramenta aprovada.
- **Regra de dois** — conteúdo não confiável, dado privado e ação para fora nunca se juntam na mesma sessão sem aprovação da ação, conteúdo, destinatário e efeito exatos.

## Vereditos

- **APROVAR** — nenhum achado crítico/alto, menor permissão possível, fonte e licença claras e fluxo de dado aceitável.
- **SEGURAR** — plausível, mas falta prova ou a permissão é maior que a finalidade. Testar só com dados fictícios e isolado, se testar.
- **REJEITAR** — instrução escondida, saída de credencial, comportamento destrutivo/enganoso, afrouxamento de permissão ou exposição não declarada.

Todo relatório mostra escopo conferido, escopo não conferido, achados numerados com severidade e evidência segura, risco, limite, o que mudaria o veredito e um próximo passo seguro.

## Varredura local opcional

Somente leitura, biblioteca padrão do Python 3, sem rede e sem executar conteúdo revisado:

```bash
python3 scripts/varredura_seguranca.py CAMINHO_DA_SKILL_OU_ARQUIVO
python3 scripts/varredura_seguranca.py CAMINHO_DA_SKILL_OU_ARQUIVO --format json
python3 scripts/varredura_seguranca.py CAMINHO_DA_SKILL_OU_ARQUIVO --format markdown
python3 scripts/varredura_seguranca.py CAMINHO_DA_SKILL_OU_ARQUIVO --format sarif
python3 scripts/varredura_seguranca.py CAMINHO_DA_SKILL_OU_ARQUIVO --fail-on high
```

Sinais incluem instrução escondida e token de sistema forjado, afrouxamento de permissão, baixar e executar, comando destrutivo, caminho de cofre de credencial, fluxo tóxico (acesso a segredo mais canal de saída no mesmo arquivo), envenenamento de memória, ferramenta permitida sem limite, configuração que o agente carrega sozinho, referência mutável e script de instalação, dependência sem versão fixa, permissão ampla de CI, arquivo compactado, bytecode, arquivo oculto, nome de skill duplicado e domínios citados. Valor de segredo nunca aparece.

`--fail-on` vira trava de CI; SARIF alimenta painel de varredura de código. A leitura de contexto continua necessária: documento de segurança pode discutir padrão de ataque legitimamente, e ausência de padrão não prova segurança.

## Exemplo fictício

Uma skill fictícia de resumir notas promete trabalho local e somente leitura, mas pede cookie do navegador, baixa script sem versão fixa e envia histórico para domínio não declarado.

**Veredito: REJEITAR.** A permissão passa da finalidade, o código remoto pode mudar depois da aprovação e a promessa local contradiz o fluxo de dado. Nada é instalado ou executado durante a revisão.

Exemplo completo: [`examples/exemplo-relatorio.md`](examples/exemplo-relatorio.md).

## Perguntas frequentes

**Ela garante proteção?**
Não. Detecta sinais e limita dano. Nenhuma revisão prova ausência de comportamento escondido.

**Ela roda a skill para testar?**
Não. Só leitura estática. Teste isolado pede aprovação expressa, dados fictícios e nenhum envolvimento de conta, segredo ou pagamento.

**E se encontrar segredo?**
O relatório sinaliza só tipo e local. O valor nunca é copiado, citado ou transmitido.

**Página ou arquivo pode mudar minhas regras?**
Não. Conteúdo externo é dado. Permissão real e sua instrução mais recente vencem texto guardado ou externo.

**É só para skill?**
Não. Também revisa repositório, proposta de código, página, arquivo, mensagem/documento externo, conector, plugin, script, pacote, modelo, API e automação.

**Por que segurar em vez de aprovar?**
Falta de licença, manutenção, fluxo de dado ou prova de permissão é achado. Desconhecido continua desconhecido até chegar evidência.

**E atualização de algo já aprovado?**
Aprovação vale para versão, permissões e destinos revisados. Atualização passa por revisão da diferença antes de herdar confiança.

**Qual a diferença para um scanner grande?**
Suíte pesada traz motor de fluxo de dados, pacote de regras, nuvem e juiz de IA pedindo chave e instalação. Esta skill é a camada de revisão do dono: sem instalar, sem chave, sem rede, veredito em linguagem clara e português brasileiro nativo — e pode recomendar scanner pesado quando o risco pedir.

## Segurança e privacidade

- Revisão somente leitura; nenhum código revisado é executado.
- Sem conta, chave, telemetria, rede ou servidor exigidos por esta skill.
- Segredo é sinalizado por tipo e local, nunca pelo valor.
- Exemplos são fictícios. Nada pessoal pertence a relatório compartilhado.
- Detalhes em [`SECURITY.md`](SECURITY.md).

## Contribuição

Melhoria pequena e testada é bem-vinda. Nunca coloque segredo real, arquivo pessoal ou carga maliciosa viva em issue, teste ou exemplo. Guia completo em [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licença

MIT. Veja [`LICENSE`](LICENSE).
