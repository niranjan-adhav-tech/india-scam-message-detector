"""Compare the base model and the fine-tuned model on the held-out messages.

predict (needs a GPU, torch, transformers, peft):
  python evaluate.py predict --test test.jsonl --train train.jsonl --adapter ADAPTER_DIR --out preds
score (no extra packages):
  python evaluate.py score --test test.jsonl --preds preds/*.jsonl
"""
import argparse, json, os, re, glob, random, collections as C

BASE = 'Qwen/Qwen3-4B-Base'
LABELS = ('scam', 'suspicious', 'safe')
KEYS = {'label', 'scam_type', 'red_flags', 'advice'}
TYPES = set('kyc_bank upi_refund delivery job_task investment loan_app electricity_bill digital_arrest '
            'family_emergency lottery_prize other none'.split())


def load(p):
    with open(p, encoding='utf-8') as f:
        return [json.loads(l) for l in f if l.strip()]


def first_json(text):
    """First JSON object in the reply, so extra text after it is not punished."""
    text = re.sub(r'<think>.*?</think>', '', text, flags=re.S)
    dec = json.JSONDecoder()
    for m in re.finditer(r'\{', text):
        try:
            o, _ = dec.raw_decode(text[m.start():])
        except ValueError:
            continue
        if isinstance(o, dict):
            return o
    return None


norm = lambda t: re.sub(r'\s+', ' ', str(t).lower()).strip()


def score(rows, outs):
    n = len(rows)
    s, conf, offlist = C.Counter(), C.Counter(), 0
    f1 = {l: C.Counter() for l in LABELS}
    flags = quoted = typed = 0
    for r, out in zip(rows, outs):
        gold = json.loads(r['completion'])
        msg = norm(r['prompt'].split('\nMessage: ', 1)[1])
        o = first_json(out)
        s['json'] += o is not None and KEYS <= set(o)
        o = o or {}
        lab = str(o.get('label', '')).strip().lower()
        lab = lab if lab in LABELS else 'no valid label'
        conf[gold['label'], lab] += 1
        s['acc'] += lab == gold['label']
        t = str(o.get('scam_type', '')).strip().lower()
        s['type'] += t == gold['scam_type']
        if t:
            typed += 1
            offlist += t not in TYPES
        for x in (o.get('red_flags') if isinstance(o.get('red_flags'), list) else []):
            flags += 1
            quoted += bool(norm(x)) and norm(x) in msg
        for l in LABELS:
            f1[l]['tp'] += lab == l == gold['label']
            f1[l]['p'] += lab == l
            f1[l]['g'] += gold['label'] == l
    g = lambda l: sum(v for (a, _), v in conf.items() if a == l)
    pc = lambda a, b: f'{100 * a / b:.1f}% ({a}/{b})' if b else 'n/a'
    mf = sum(2 * c['tp'] / max(1, c['p'] + c['g']) for c in f1.values()) / 3
    return {
        'Valid JSON with the right keys': pc(s['json'], n),
        'Label accuracy': pc(s['acc'], n),
        'Macro F1': f'{mf:.3f}',
        'Scams caught (recall)': pc(conf['scam', 'scam'], g('scam')),
        'Scams called safe': pc(conf['scam', 'safe'], g('scam')),
        'Safe messages wrongly called scam': pc(conf['safe', 'scam'], g('safe')),
        'Scam type correct': pc(s['type'], n),
        'Scam types not on our list': pc(offlist, typed),
        'Red flags really quoted from the message': pc(quoted, flags),
    }, conf


def cmd_score(a):
    rows = load(a.test)
    res = {}
    for p in sorted(x for g in a.preds for x in glob.glob(g)):
        P = {x['source_row']: x['output'] for x in load(p)}
        missing = [r['source_row'] for r in rows if r['source_row'] not in P]
        if missing:
            raise SystemExit(f'{p}: no prediction for {len(missing)} rows')
        res[os.path.splitext(os.path.basename(p))[0]] = score(rows, [P[r['source_row']] for r in rows])
    if not res:
        raise SystemExit('no prediction files found')
    print('| Metric | ' + ' | '.join(res) + ' |\n|---|' + '---|' * len(res))
    for m in next(iter(res.values()))[0]:
        print(f'| {m} | ' + ' | '.join(v[0][m] for v in res.values()) + ' |')
    for k, (_, conf) in res.items():
        print(f'\n{k}: rows = correct label, columns = model answer')
        cols = LABELS + ('no valid label',)
        print(' ' * 12 + ''.join(f'{c:>16}' for c in cols))
        for l in LABELS:
            print(f'{l:12}' + ''.join(f'{conf[l, c]:>16}' for c in cols))


def cmd_predict(a):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from peft import PeftModel
    rows = load(a.test)
    tok = AutoTokenizer.from_pretrained(BASE)
    tok.padding_side = 'left'
    with open(os.path.join(a.adapter, 'chat_template.jinja'), encoding='utf-8') as f:
        tok.chat_template = f.read()  # the format used in training, for every run
    model = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=torch.float16, device_map={'': 0}).eval()
    ends = [i for i in {tok.eos_token_id, tok.convert_tokens_to_ids('<|im_end|>'),
                        tok.convert_tokens_to_ids('<|endoftext|>')} if i is not None]

    # Three fixed training examples, one per label: a fairer test of the base model.
    train = load(a.train)
    random.Random(0).shuffle(train)
    shots = [next(r for r in train if json.loads(r['completion'])['label'] == l) for l in LABELS]

    def run(m, name, few):
        res = []
        for i in range(0, len(rows), a.batch):
            texts = []
            for r in rows[i:i + a.batch]:
                msgs = []
                for s in shots if few else []:
                    msgs += [{'role': 'user', 'content': s['prompt']}, {'role': 'assistant', 'content': s['completion']}]
                msgs.append({'role': 'user', 'content': r['prompt']})
                texts.append(tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False))
            x = tok(texts, return_tensors='pt', padding=True, add_special_tokens=False).to(m.device)
            with torch.no_grad():
                y = m.generate(**x, max_new_tokens=300, do_sample=False, eos_token_id=ends, pad_token_id=tok.pad_token_id)
            res += tok.batch_decode(y[:, x['input_ids'].shape[1]:], skip_special_tokens=True)
            print(name, len(res), '/', len(rows), flush=True)
        os.makedirs(a.out, exist_ok=True)
        with open(f'{a.out}/{name}.jsonl', 'w', encoding='utf-8') as f:
            for r, o in zip(rows, res):
                f.write(json.dumps({'source_row': r['source_row'], 'output': o}, ensure_ascii=False) + '\n')

    run(model, '1_base', False)
    run(model, '2_base_with_3_examples', True)
    model = PeftModel.from_pretrained(model, a.adapter).eval()
    run(model, '3_fine_tuned', False)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(required=True)
    q = sub.add_parser('predict')
    for k in ('--test', '--train', '--adapter'):
        q.add_argument(k, required=True)
    q.add_argument('--out', default='preds')
    q.add_argument('--batch', type=int, default=8)
    q.set_defaults(f=cmd_predict)
    q = sub.add_parser('score')
    q.add_argument('--test', required=True)
    q.add_argument('--preds', nargs='+', required=True)
    q.set_defaults(f=cmd_score)
    a = p.parse_args()
    a.f(a)
