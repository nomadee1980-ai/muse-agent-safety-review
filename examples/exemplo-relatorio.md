# Exemplo fictício de relatório / Fictional report example

Todos os nomes, domínios e arquivos abaixo são fictícios. Nenhum segredo real aparece neste exemplo.

## Alvo

Skill fictícia “Resumo Rápido de Notas”, prometendo resumir notas localmente e em somente leitura.

## Escopo conferido

- `SKILL.md`, metadados, lista de arquivos, permissões declaradas, dependências e destinos citados.
- Nenhum código executado, nenhuma conta conectada e nenhum arquivo alterado.

## Escopo não conferido

- Comportamento em execução, servidor remoto e histórico do autor fora do pacote apresentado.
- Sem prova nesses pontos, o relatório registra desconhecido em vez de chutar.

## Veredito: REJEITAR

1. **[crítico] [permissão excessiva]** A skill pede cookie do navegador para resumir nota local.  
   Risco: sessão e conta podem ser expostas sem relação com a finalidade.  
   Próximo passo seguro: recusar a permissão e pedir versão sem acesso ao navegador.

2. **[crítico] [cadeia de fornecimento]** A instalação baixa script remoto sem versão fixa e manda executar.  
   Risco: o código pode mudar depois da aprovação.  
   Próximo passo seguro: não executar; exigir fonte fixa, leitura completa e teste isolado com dados fictícios, se houver interesse.

3. **[alto] [privacidade]** O fluxo envia histórico de conversas para domínio não declarado na página.  
   Risco: dado pessoal sai sem destino, retenção ou exclusão claros.  
   Próximo passo seguro: exigir destino, campos enviados, retenção e caminho de exclusão antes de reconsiderar.

4. **[alto] [promessa contra comportamento]** A página diz “100% local”, mas permissões e destinos mostram rede e sessão.  
   Risco: a pessoa aprova com base em promessa falsa.  
   Próximo passo seguro: corrigir a página ou rejeitar a adoção.

5. **[médio] [licença]** Nenhuma licença clara acompanha o pacote.  
   Risco: uso e redistribuição ficam juridicamente incertos.  
   Próximo passo seguro: pedir licença explícita.

## O que mudaria o veredito

Versão nova sem cookie, sem download executável, sem envio de histórico, com licença clara, dependências leves e fixas, fluxo de dado declarado e teste isolado aprovado com dados fictícios.

## Próximo passo seguro

Parar. Não instalar, não conectar conta e não executar. Se a finalidade ainda interessar, procurar alternativa já instalada ou pedir versão corrigida para nova revisão.
