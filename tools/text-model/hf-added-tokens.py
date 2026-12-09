#!/usr/bin/env python3
"""Print every added token of a Hugging Face tokenizer.json, one per line, sorted, special or not. A summary (counts,
special and non-special) goes to standard error.

Use it for a model whose engine matches every added token as a whole token in prompt text. DeepSeek V4.1 is one:
its reference tokenizer matches every added token, and the strix-halo-engine-lab tokenizer that serves it on the
pair retypes the GGUF's whole added-token block so that it matches them too, with special parsing on or off
(src/serve/bpe_tokenizer.cpp at 697e0a929634, lines 655-670 and 858-866). gguf-special-tokens.py is not enough
for such a model: the DeepSeek GGUF types the non-special added tokens (<｜User｜>, <think>, ...) as normal.

The output is the data file poc-rs/crates/chat/src/deepseek-v4.1-special-tokens.txt, from which the chat bridge
neutralizes message text.

Usage: python3 -I hf-added-tokens.py tokenizer.json > deepseek-v4.1-special-tokens.txt"""
import json
import sys


def main(path):
    with open(path, encoding='utf-8') as f:
        added = json.load(f)['added_tokens']
    tokens = sorted({a['content'] for a in added})
    if len(tokens) != len(added):
        raise SystemExit('%d added tokens but %d distinct texts' % (len(added), len(tokens)))
    for tok in tokens:
        if not tok or '\n' in tok or '\r' in tok:
            raise SystemExit('added token %r cannot be written one per line' % tok)
    sys.stdout.buffer.write(''.join(tok + '\n' for tok in tokens).encode('utf-8'))
    special = sum(1 for a in added if a.get('special'))
    print(json.dumps(dict(n_added=len(added), special=special, not_special=len(added) - special,
                          ids=[min(a['id'] for a in added), max(a['id'] for a in added)])), file=sys.stderr)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
