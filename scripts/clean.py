"""raw JSONL -> cleaned JSONL. Every dropped or changed row is logged with its reason."""
import sys,os,re,json,collections as C
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding='utf-8')
from common import hi
src,outdir=sys.argv[1],sys.argv[2]
X=json.load(open(src,encoding='utf-8'));log=[];keep=[]
# --- hand decisions after reading every safe/suspicious row ---
DROP={2:'broken sender',936:'broken sender',145:'cut-off message',738:'cut-off message',337:'broken message',294:'unmasked account number',
 59:'ambiguous prize notice',122:'implausible as safe',622:'implausible as safe',873:'implausible as safe',199:'implausible as safe',634:'implausible as safe',
 108:'unclear label',557:'unclear label',485:'unclear label',242:'conflicts with similar suspicious rows',977:'unclear label',369:'unnatural message',391:'unclear label',217:'unclear label',
 117:'harmless message marked scam',20:'asks about a scam, is not one',429:'asks about a scam, is not one',742:'asks about a scam, is not one',459:'cut-off message',534:'cut-off message',986:'cut-off message',6:'broken message',
 85:'harmless message marked scam',257:'harmless message marked scam',66:'unclear label',130:'unclear label',360:'unclear label',693:'unclear label'}
# same unverifiable 'relative needs money' story as the rows labelled suspicious
TO_SUSP={144,179,180,303,390,478,672,760,866}
TO_SAFE={4:'d',19:'b',92:'d',111:'b',146:'f',158:'d',437:'d',509:'t',600:'t',615:'b',831:'b',842:'d',911:'f'}
TO_SCAM={330:'electricity_bill',400:'lottery_prize',633:'delivery',815:'lottery_prize',818:'lottery_prize',891:'lottery_prize'}
SAFE_ADV={'d':'This looks like a routine delivery update. Track the order in the official app and do not share any OTP until you have the parcel.',
 'b':"This looks like a routine bill or plan reminder. Pay through the company's official app or website.",
 't':'This looks like a routine transaction alert. If you do not recognise it, call the number printed on your card or passbook.',
 'f':'Yeh ghar ka normal message lagta hai. Paise bhejne se pehle chaho to ek baar call kar lo.'}
OVR=json.load(open(sys.argv[3],encoding='utf-8')) if len(sys.argv)>3 else {}
OFFICIAL=('cybercrime.gov.in','sbi.co.in','onlinesbi.sbi','amazon.in','upstox.com')
URL=re.compile(r'\b(?:hxxps?|https?)://[^\s,;"”)]+|\b(?:[a-z0-9-]+\.)+(?:com|in|xyz|org|net|co|ly|info|online|site|top|club|io)\b(?:/[^\s,;"”)]*)?',re.I)
def fixurl(t):
    def f(m):
        u=m[0]
        if m.start() and t[m.start()-1]=='@': return u
        h=re.sub(r'^\w+://','',u);host,_,path=h.partition('/')
        if 'example' in host.lower() or host.lower().removeprefix('www.') in OFFICIAL: return re.sub('^hxxp','http',u)
        lab=re.sub(r'[^a-z0-9-]','',host.lower().removeprefix('www.').split('.')[0]) or 'link'
        tail=re.search(r'[.!?]+$',u);tail=tail[0] if tail and not path else ''
        return f'{lab}.example.com'+('/'+path if path else '')+tail
    return URL.sub(f,t)
def mask(t): return re.sub(r'(?<![\dX])((?:\+?91[- ]?)?[6-9]\d)\d{3}[- ]?\d{3}(\d\d)(?![\dX])',r'\1XXXXXX\2',t)
def sender(s):
    s=s.strip().strip('"').strip()
    m=re.match(r"business header\s*[:(]?\s*['\"]?([^)'\"]+)['\"]?\)?\s*$",s,re.I)
    if m and m[1].strip(): return f'{m[1].strip()} (Business Header)'
    s=re.sub(r'^an? unknown (number|contact)','Unknown Number',s,flags=re.I)
    m=re.match(r"^(\+91[^(]*?)\s*\((?:unknown(?: number)?|not saved)\)$",s,re.I)
    if m: return f'Unknown Number ({m[1].strip()})'
    if re.fullmatch(r'unknown( contact| number)?',s,re.I): return 'Unknown Number'
    return s.strip("'")
norm=lambda t:re.sub(r'[^a-z0-9₹\u0900-\u097f]+',' ',t.lower()).strip()
def drop(x,why): log.append(dict(id=x['id'],action='dropped',reason=why,label=x['label'],message=x['message'] or x['prompt'][:200]))
for x in X:
    i=x['id'];m=x['message'];s=x['sender']
    if i in DROP: drop(x,DROP[i]);continue
    if not m: drop(x,'layout could not be read');continue
    if not s: drop(x,'no sender given');continue
    if re.search(r'fake|scam|fraud|phish|spam',s,re.I): drop(x,'sender name gives away the answer');continue
    m=re.sub(r'[\u4e00-\u9fff].*$','',m,flags=re.S).strip()
    if len(s)>70 or '|' in s or (re.match(r's\b',s)) or re.search(r'evaluate|analy[sz]e',s,re.I): drop(x,'broken sender');continue
    if re.search(r'withheld before release',m+s,re.I): drop(x,'names a real company or person in a fraud case');continue
    if re.search(r'json|classif|red flags?\b|the text says|phishing (?:link|attempt)|\[file',m,re.I) : drop(x,'message contains answer hints or notes');continue
    if x['kind']=='prose':
        p=x['prompt'].replace('\\n','\n').replace('**','');j=p.find(m);rest=p[j+len(m)+1:]
        if re.match(r'\s?[a-z]{1,3}\b[^.]{0,200}[\'"]',rest) or rest[:1].isalnum(): drop(x,'cut-off message');continue
    if len(m)<25: drop(x,'too short');continue
    lab,ty,fl,adv=x['label'],x['scam_type'],list(x['red_flags']),x['advice'].strip();ch=[]
    if i in TO_SAFE: ch.append(f'{lab}->safe');lab,ty,fl,adv='safe','none',[],SAFE_ADV[TO_SAFE[i]]
    if i in TO_SCAM:
        ch.append(f'{lab}->scam');lab,ty='scam',TO_SCAM[i]
        if '1930' not in adv: adv=re.sub(r'[^.!?]$',lambda z:z[0]+'.',adv)+' If you have lost money, call 1930 or report at cybercrime.gov.in.'
    if i in TO_SUSP: ch.append('scam->suspicious');lab,ty='suspicious','family_emergency'
    if lab=='scam' and '1930' not in adv: adv=re.sub(r'([^.!?])$',r'\1.',adv)+(' Agar paise gaye hain to 1930 par call karein ya cybercrime.gov.in par report karein.' if hi(m) else ' If you have lost money, call 1930 or report at cybercrime.gov.in.');ch.append('added 1930 helpline')
    if lab=='suspicious' and ty=='none': ty='family_emergency' if i==48 else 'other';ch.append('filled in missing type')
    if lab=='safe': ty,fl='none',[]
    s2,m2=sender(s),fixurl(mask(m));fl=[fixurl(mask(f)) for f in fl]
    hay=norm(m2);ok=[f for f in fl if norm(f) and norm(f) in hay]
    if len(ok)<len(fl): ch.append('removed red flags not quoted from the message')
    if lab!='safe' and not ok: drop(x,'no red flag quoted from the message');continue
    if m2!=m: ch.append('masked number or replaced link')
    if str(i) in OVR: adv=OVR[str(i)];ch.append('advice rewritten in the message language')
    keep.append(dict(id=i,channel=x['channel'],sender=s2,message=re.sub(r'[ \t]+',' ',m2),label=lab,scam_type=ty,red_flags=ok,advice=adv,ch=ch,kind=x['kind']))
# --- language of advice ---
tmp=[]
for k in keep:
    if hi(k['message'])!=hi(k['advice']):
        if k['label']=='scam': log.append(dict(id=k['id'],action='dropped',reason='advice in the wrong language',label='scam',message=k['message']));continue
        k['mis']=True
    tmp.append(k)
keep=tmp
# --- near duplicates: word-pair overlap with numbers and links neutralised ---
def sh(t):
    t=re.sub(r'\S*example\S*',' link ',t.lower());w=re.sub(r'[^a-z\u0900-\u097f ]+',' ',re.sub(r'[\dx₹]{2,}',' ',t)).split()
    return set(zip(w,w[1:])) or set(w)
def sim(a,b): return len(a&b)/max(1,len(a|b))
kept=[];conf=[]
for k in keep:
    k['sh']=sh(k['message']);d=next((j for j in kept if sim(k['sh'],j['sh'])>=.5),None)
    if d:
        why=f"near-duplicate of row {d['id']}"+('' if d['label']==k['label'] else ' with a different label')
        if d['label']!=k['label']: conf.append((d,k))
        log.append(dict(id=k['id'],action='dropped',reason=why,label=k['label'],message=k['message']));continue
    kept.append(k)
INS='''Classify the message below as scam, suspicious or safe. Reply with only a JSON object with the keys label, scam_type, red_flags and advice. red_flags holds up to 3 phrases quoted from the message. Write advice in the language of the message.'''
os.makedirs(outdir,exist_ok=True)
with open(outdir+'/scam_messages_clean.jsonl','w',encoding='utf-8') as f:
    for k in kept:
        f.write(json.dumps(dict(prompt=f"{INS}\n\nChannel: {k['channel']}\nSender: {k['sender']}\nMessage: {k['message']}",completion=json.dumps({a:k[a] for a in('label','scam_type','red_flags','advice')},ensure_ascii=False),source_row=k['id']),ensure_ascii=False)+'\n')
for k in kept:
    if k['ch']: log.append(dict(id=k['id'],action='changed',reason='; '.join(k['ch']),label=k['label'],message=k['message']))
with open(outdir+'/cleaning_log.jsonl','w',encoding='utf-8') as f:
    for l in log: f.write(json.dumps(l,ensure_ascii=False)+'\n')
print('KEPT',len(kept),C.Counter(k['label'] for k in kept))
print('types',C.Counter(k['scam_type'] for k in kept))
print('dropped',C.Counter(re.sub(r'row \d+','row N',l['reason']) for l in log if l['action']=='dropped'))
print('changed',C.Counter(r for k in kept for r in k['ch']))
for n,g in dict(unknown=lambda k:'Unknown' in k['sender'],link=lambda k:bool(URL.search(k['message'])),hinglish=lambda k:hi(k['message']),saved=lambda k:bool(re.search('saved',k['sender'],re.I))).items(): print(n,sorted(C.Counter((g(k),k['label']) for k in kept).items()))
print('scam advice without 1930',sum(k['label']=='scam' and '1930' not in k['advice'] for k in kept))
if '-v' in sys.argv or len(sys.argv)<=3:
    print('\nCONFLICTS');[print(a['id'],a['label'],a['message'][:130],'\n   ',b['id'],b['label'],b['message'][:130]) for a,b in conf]
    print('\nMISLANG');[print(k['id'],k['label'],'|',k['message'][:170].replace('\n',' '),'\n   ->',k['advice']) for k in kept if k.get('mis')]
    print('\nSCAM saved contact');[print(k['id'],k['message'][:150]) for k in kept if k['label']=='scam' and re.search('saved',k['sender'],re.I)]
    print('\nENDS ODD');[print(k['id'],k['message'][-90:]) for k in kept if k['kind']=='prose' and not re.search(r'[.!?…)\U0001F300-\U0001FAFF]$|example\S*$',k['message'])]
