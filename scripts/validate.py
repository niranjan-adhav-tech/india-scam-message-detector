"""Independent check of the cleaned file (does not import the cleaner)."""
import sys,json,re,collections as C,difflib,random
sys.stdout.reconfigure(encoding='utf-8')
T=set('kyc_bank upi_refund delivery job_task investment loan_app electricity_bill digital_arrest family_emergency lottery_prize other none'.split())
R=[json.loads(l) for l in open(sys.argv[1],encoding='utf-8')];E=C.defaultdict(list);M=[]
for r in R:
    i=r['source_row'];o=json.loads(r['completion']);b=r['prompt'].split('\n\nChannel: ',1)[1]
    ch,b=b.split('\nSender: ',1);s,m=b.split('\nMessage: ',1);M.append((i,s,m,o))
    if list(o)!=['label','scam_type','red_flags','advice'] or o['scam_type'] not in T or ch not in('SMS','WhatsApp'):E['format'].append(i)
    if (o['label']=='safe')!=(o['scam_type']=='none'):E['label/type mismatch'].append((i,o['label'],o['scam_type']))
    if (o['label']=='safe')!=(not o['red_flags']) or len(o['red_flags'])>3:E['flags'].append(i)
    if o['label']=='scam' and '1930' not in o['advice']:E['no 1930'].append(i)
    if o['label']!='scam' and '1930' in o['advice']:E['1930 in non-scam'].append(i)
    if re.search(r'(?<!\d)[6-9]\d{9}(?!\d)',m+s):E['unmasked number'].append(i)
    if re.search(r'json|classif|red.?flag|act(ing)? as|as an? (senior|qa)|\\n|[\u4e00-\u9fff]|fake|this is a scam',m+s,re.I):E['possible hint'].append((i,s[:30],m[:140]))
    if m.count('"')%2 or m[:1].islower():E['odd edges'].append((i,m[:80]))
for a in range(len(M)):
    for b in range(a):
        x,y=M[a][2].lower(),M[b][2].lower()
        if abs(len(x)-len(y))<.25*max(len(x),len(y)):
            q=difflib.SequenceMatcher(None,x,y,autojunk=False)
            if q.real_quick_ratio()>.85 and q.quick_ratio()>.85 and q.ratio()>.85: E['similar>0.85'].append((M[b][0],M[a][0],M[b][3]['label'],M[a][3]['label']))
print(len(R),C.Counter(x[3]['label'] for x in M))
for k,v in E.items(): print(k,len(v),v[:14])
random.seed(8)
for i,s,m,o in random.sample(M,10): print('\n',i,'|',s,'|',m[:260],'\n  ',json.dumps(o,ensure_ascii=False))
