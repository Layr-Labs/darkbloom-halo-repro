#!/usr/bin/env python3
"""Print the special tokens of a GGUF vocabulary, one per line, sorted: every token whose type is CONTROL (3),
USER_DEFINED (4) or UNKNOWN (2). These are the types that llama.cpp's tokenizer matches as whole tokens in prompt
text (llama-vocab.cpp, cache_special_tokens). Tokens of type UNUSED (5), such as padding tokens, are not matched
and are not printed.

The output is the data file of a model that llama-server serves, such as
poc-rs/crates/chat/src/qwen4-special-tokens.txt or gemma4-special-tokens.txt, from which the chat bridge neutralizes
message text. A summary (architecture, tokenizer, counts by type) goes to standard error.

Usage: python3 -I gguf-special-tokens.py FILE.gguf > qwen4-special-tokens.txt
For a split GGUF, give the first split: it holds the vocabulary."""
import json
import struct
import sys

SPECIAL_TYPES = (2, 3, 4)
SCALAR = {0: 'B', 1: 'b', 2: 'H', 3: 'h', 4: 'I', 5: 'i', 6: 'f', 7: '?', 10: 'Q', 11: 'q', 12: 'd'}


def main(path):
    f = open(path, 'rb')

    def rd(fmt):
        n = struct.calcsize(fmt)
        return struct.unpack('<' + fmt, f.read(n))

    def rstr():
        (n,) = rd('Q')
        return f.read(n).decode('utf-8', 'surrogatepass')

    def rval(t):
        if t in SCALAR:
            return rd(SCALAR[t])[0]
        if t == 8:
            return rstr()
        if t == 9:
            (et,) = rd('I')
            (n,) = rd('Q')
            if et in SCALAR:
                fmt = SCALAR[et]
                return list(struct.unpack('<%d%s' % (n, fmt), f.read(n * struct.calcsize(fmt))))
            return [rval(et) for _ in range(n)]
        raise SystemExit('unknown GGUF type %d' % t)

    if f.read(4) != b'GGUF':
        raise SystemExit('%s: not a GGUF file' % path)
    (version,) = rd('I')
    (_n_tensors,) = rd('Q')
    (n_kv,) = rd('Q')
    kv = {}
    for _ in range(n_kv):
        k = rstr()
        (t,) = rd('I')
        kv[k] = rval(t)
    tokens = kv['tokenizer.ggml.tokens']
    types = kv['tokenizer.ggml.token_type']
    if len(tokens) != len(types):
        raise SystemExit('%d tokens but %d token types' % (len(tokens), len(types)))
    special = sorted({tok for tok, ty in zip(tokens, types) if ty in SPECIAL_TYPES})
    for tok in special:
        if not tok or '\n' in tok or '\r' in tok:
            raise SystemExit('special token %r cannot be written one per line' % tok)
    by_type = {}
    for ty in types:
        by_type[ty] = by_type.get(ty, 0) + 1
    sys.stdout.buffer.write(''.join(tok + '\n' for tok in special).encode('utf-8'))
    summary = dict(gguf_version=version, architecture=kv.get('general.architecture'), pre=kv.get('tokenizer.ggml.pre'),
                   model=kv.get('tokenizer.ggml.model'), n_vocab=len(tokens), type_counts=by_type, n_special=len(special))
    print(json.dumps(summary, ensure_ascii=False), file=sys.stderr)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
