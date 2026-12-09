"""Render the chat bridge's DeepSeek V4.1 test cases with DeepSeek's own encoder in chat mode, and, if jinja2 is
installed, check that the model's chat_template.jinja renders the same prompts. The output is
poc-rs/crates/chat/src/testdata/deepseek-v4.1/encoder-cases.json.

Usage: python3 -I deepseek-encoder-cases.py MODEL_DIR deepseek-v4.1-cases-in.json OUT.json
MODEL_DIR holds encoding/encoding.py and chat_template.jinja of deepseek-ai/DeepSeek-V4.1-Flash-1017 at revision
08c8657f02291e11b6f6b63e0e16014f8e748518. The encoder is imported from MODEL_DIR, so keep that directory apart from
this script."""
import hashlib, json, os, sys
model_dir, cases_in, out_path = sys.argv[1:4]
enc_path = os.path.join(model_dir, 'encoding', 'encoding.py')
sys.path.insert(0, os.path.join(model_dir, 'encoding'))
import encoding  # the pinned reference encoder
cases = json.load(open(cases_in, encoding='utf-8'))
try:
    import jinja2
    env = jinja2.sandbox.ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True) if hasattr(jinja2, 'sandbox') else None
    if env is None:
        from jinja2 import sandbox
        env = sandbox.ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True)
    def raise_exception(msg): raise jinja2.TemplateError(msg)
    env.globals['raise_exception'] = raise_exception
    tpl = env.from_string(open(os.path.join(model_dir, 'chat_template.jinja'), encoding='utf-8').read())
    jinja_version = jinja2.__version__
except ImportError:
    tpl, jinja_version = None, None
res, jinja_same = [], []
for c in cases:
    prompt = encoding.encode_messages(c['messages'], thinking_mode='chat')
    row = {'name': c['name']}
    if 'raw' in c:
        row['raw'] = c['raw']
    row['messages'] = c['messages']
    row['prompt'] = prompt
    res.append(row)
    if tpl is not None:
        j = tpl.render(messages=c['messages'], thinking_mode='chat', add_generation_prompt=True)
        jinja_same.append((c['name'], j == prompt))
sha = hashlib.sha256(open(enc_path, 'rb').read()).hexdigest()
doc = {
    'source': 'Rendered by DeepSeek-V4.1 encoding/encoding.py (deepseek-ai/DeepSeek-V4.1-Flash-1017, revision '
              '08c8657f02291e11b6f6b63e0e16014f8e748518, MIT, see LICENSE) with encode_messages(messages, '
              'thinking_mode="chat"). "raw", where present, is the bridge input; "messages" is the same text '
              'neutralized, as the encoder got it.',
    'encoder': {'path': 'encoding/encoding.py', 'sha256': sha, 'thinking_mode': 'chat'},
    'cases': res,
}
json.dump(doc, open(out_path, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
open(out_path, 'a').write('\n')
print(json.dumps({'cases': len(res), 'encoder_sha256': sha, 'jinja2': jinja_version, 'jinja_equal': jinja_same}, ensure_ascii=False))
