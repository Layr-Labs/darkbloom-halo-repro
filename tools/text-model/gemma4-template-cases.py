#!/usr/bin/env python3
"""Render the chat bridge's Gemma 4 test cases with the model's own chat template, as a chat API would: the
template is tokenizer.chat_template of the served GGUF, rendered by jinja2's ImmutableSandboxedEnvironment
(trim_blocks, lstrip_blocks) with add_generation_prompt=True and enable_thinking=False. The output is
poc-rs/crates/chat/src/testdata/gemma4/template-cases.json.

The template writes bos_token first. llama-server's raw completions endpoint adds BOS itself (the GGUF has
tokenizer.ggml.add_bos_token = true), so the bridge does not write it: the script renders with bos_token '<bos>',
checks that the output starts with it, and stores the prompt without it.

Usage: python3 -I gemma4-template-cases.py MODEL.gguf gemma4-cases-in.json OUT.json
MODEL.gguf is ggml-org/gemma-4-26B-A4B-it-GGUF revision 1ca99aae748b4b01f609fa51eb23682ee5f00b85,
gemma-4-26B-A4B-it-Q4_0.gguf; only its metadata is read, so the first 40 MiB are enough. The file is data: run with
python3 -I and keep it apart from this script."""
import hashlib
import json
import struct
import sys

SCALAR = {0: 'B', 1: 'b', 2: 'H', 3: 'h', 4: 'I', 5: 'i', 6: 'f', 7: '?', 10: 'Q', 11: 'q', 12: 'd'}


def gguf_metadata(path):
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
                f.seek(n * struct.calcsize(SCALAR[et]), 1)
                return None
            for _ in range(n):
                rval(et)
            return None
        raise SystemExit('unknown GGUF type %d' % t)

    if f.read(4) != b'GGUF':
        raise SystemExit('%s: not a GGUF file' % path)
    rd('I')
    rd('Q')
    (n_kv,) = rd('Q')
    kv = {}
    for _ in range(n_kv):
        k = rstr()
        (t,) = rd('I')
        kv[k] = rval(t)
    return kv


def main(gguf, cases_in, out_path):
    from jinja2 import TemplateError, __version__ as jinja_version
    from jinja2.sandbox import ImmutableSandboxedEnvironment

    kv = gguf_metadata(gguf)
    source = kv['tokenizer.chat_template']
    if kv.get('tokenizer.ggml.add_bos_token') is not True:
        raise SystemExit('the GGUF does not ask for BOS: the bridge would have to write it')
    env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True)

    def raise_exception(msg):
        raise TemplateError(msg)

    env.globals['raise_exception'] = raise_exception
    template = env.from_string(source)
    cases = json.load(open(cases_in, encoding='utf-8'))
    res = []
    for c in cases:
        out = template.render(messages=c['messages'], bos_token='<bos>', add_generation_prompt=True,
                              enable_thinking=False)
        if not out.startswith('<bos>'):
            raise SystemExit('case %s: the prompt does not start with <bos>' % c['name'])
        res.append({'name': c['name'], 'messages': c['messages'], 'prompt': out[len('<bos>'):]})
    sha = hashlib.sha256(source.encode('utf-8')).hexdigest()
    doc = {
        'source': 'Rendered by the chat template of ggml-org/gemma-4-26B-A4B-it-GGUF revision '
                  '1ca99aae748b4b01f609fa51eb23682ee5f00b85, gemma-4-26B-A4B-it-Q4_0.gguf (tokenizer.chat_template, '
                  '"Google Gemma 4 Canonical Chat Template", published 2026-07-09; Apache-2.0), with jinja2 %s '
                  'ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True), add_generation_prompt=True, '
                  'enable_thinking=False. "prompt" is the output without the leading <bos>, which llama-server '
                  'adds itself.' % jinja_version,
        'template': {'sha256': sha, 'enable_thinking': False},
        'cases': res,
    }
    with open(out_path, 'w', encoding='utf-8') as out:
        json.dump(doc, out, ensure_ascii=False, indent=1)
        out.write('\n')
    print(json.dumps({'cases': len(res), 'template_sha256': sha, 'jinja2': jinja_version}))


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    main(*sys.argv[1:4])
