# QRAnimated — o codec dos quadros do QR animado

Este módulo é o **codec puro** (conteúdo ↔ quadros `SBXQ:<crc32>:i/N:<chunk>`, §9 da `criptografia.md`). A exibição, a câmera
e a barra de progresso (alimentada pelo `QRAnimatedDecoder.state`) são do app.

**Produção (desde 18/09/2026, medida nos dois aparelhos):** chunk de **2.196 B** por quadro (QR v40, nível L), o mesmo para o
conteúdo e para o convite (`QRContentFrames.chunkSize`, em `QRContentTransport.swift`); exibição a **15 fps**
(`AnimatedQRFramesView`); teto de **128 KiB** por conteúdo (`QRPayloadRouter.maxBytes`). O convite (~14,8 KB) sai em 7 quadros,
~1 s de leitura. A história da calibração (os 200 B e 5 fps de junho, os 300 B de 14/09) está no §9 e em
`implementacao/leitor-qr-maximo.md` ("Execução 18/09").

O `chunkSize` do `QRAnimatedEncoder` é parâmetro de quem chama (o `init(chunkSize:)` não tem default) — todo
chamador de produção passa o valor de produção.

Limite honesto registrado (§9): flood ativo com `(crc, N)` copiado = DoS de pareamento (o recheck final pega e o decoder
RESETA; o atacante nega, nunca forja). Mitigação é UX: timeout com orientação de reposicionamento. Nada a codar além disso.
