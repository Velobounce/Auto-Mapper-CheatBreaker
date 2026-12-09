# Auto Mapper CheatBreaker

Auto Mapping CheatBreaker, você não precisa pagar nada por isso, se divirta.

O **MapperCB** é uma ferramenta para encontrar possíveis mappings de classes e métodos do CheatBreaker. Ela ajuda desenvolvedores a relacionar nomes legíveis do Minecraft com nomes ofuscados usados pelo cliente.

## Como funciona

O programa analisa o arquivo `.patch` instalado do CheatBreaker e compara as instruções dos seus métodos com as do Minecraft 1.8.9 original. Para identificar uma classe, ele procura correspondências únicas de métodos e verifica se ela é o melhor candidato nos dois sentidos. O resultado é salvo em um relatório `.txt`, junto com um inventário dos símbolos encontrados.

O CheatBreaker não precisa estar aberto: a análise é feita no arquivo instalado, sem injeção no processo.

## Como usar

1. Baixe o pacote na página de [Releases](https://github.com/Velobounce/Auto-Mapper-CheatBreaker/releases/latest).
2. Extraia o ZIP e execute `Mapper.cmd`.
3. Aguarde a análise e abra o relatório na pasta `relatorios`.

O pacote inclui Python portátil para Windows x64. Para identificar nomes por comparação, é necessário ter o CheatBreaker e o Minecraft 1.8.9 original instalados.

## Limites

Os resultados são baseados em evidências de bytecode e devem ser validados antes do uso. O programa não identifica atualmente os nomes dos campos nem garante encontrar todas as classes ou métodos. Após uma atualização do CB, ele tenta fazer a identificação novamente; mudanças no código podem tornar algumas correspondências ambíguas ou impedir sua identificação.

Os nomes de referência do Minecraft vêm de [mappings-extracted](https://github.com/BigBroadBean/mappings-extracted/tree/main/1.8.9).

**Velobounce.**

O relatório separa identificações com evidência forte de candidatos por estrutura ou fluxo que precisam de revisão. A comparação estrutural usa descritores e membros; semelhança não comprova identidade. A normalização de fluxo reconhece algumas sequências sem efeito inspiradas no OpenAllatori, mas não confirma que o CheatBreaker use esse ofuscador.

Ao executar novamente, o MapperCB compara o arquivo atual com o retrato salvo em `estado` e tenta transportar nomes com evidência forte quando os identificadores mudam. Para a primeira comparação, é necessário executar antes da atualização; resultados ambíguos não são promovidos. Mudanças no comportamento ou na estrutura podem impedir a identificação automática.
