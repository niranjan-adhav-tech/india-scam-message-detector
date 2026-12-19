"""Clean batch 2, merge with cleaned batch 1, balance, split. Args: extracted2.json batch1_clean.jsonl outdir"""
import sys,os,re,json,random,collections as C
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding='utf-8')
from common import hi
OFFICIAL=('cybercrime.gov.in','sbi.co.in','onlinesbi.sbi','amazon.in','upstox.com','mahadiscom.in','bsesdelhi.com','tnebltd.gov.in')
URL=re.compile(r'\b(?:hxxps?|https?)://[^\s,;"”)]+|\b(?:[a-z0-9-]+\.)+(?:com|in|xyz|org|net|co|ly|info|online|site|top|club|io)\b(?:/[^\s,;"”)]*)?',re.I)
def fixurl(t):
    def f(m):
        u=m[0]
        if m.start() and t[m.start()-1]=='@': return u
        h=re.sub(r'^\w+://','',u);host,_,path=h.partition('/');host=host.rstrip('.!?')
        if host.lower().endswith('example.com') and (host.lower()=='example.com' or host.lower().endswith('.example.com')) or host.lower().removeprefix('www.') in OFFICIAL: return re.sub('^hxxp','http',u)
        lab=re.sub(r'-?example','',host.lower().removeprefix('www.').split('.')[0]) or 'link'
        tail=(re.search(r'[.!?]+$',u) or [''])[0] if not path else ''
        return f'{lab}.example.com'+('/'+path if path else '')+tail
    return URL.sub(f,t)
def mask(t): return re.sub(r'(?<![\dX#])((?:\+?91[- ]?)?[6-9]\d)\d{3}[- ]?\d{3}(\d\d)(?![\dX])',r'\1XXXXXX\2',t)
norm=lambda t:re.sub(r'[^a-z0-9₹\u0900-\u097f]+',' ',t.lower()).strip()
def send(s):
    s=s.strip()
    if re.fullmatch(r'unknown( contact| number)?',s,re.I): return 'Unknown Number'
    if re.fullmatch(r'[+\dX][\dX\s-]{6,}',s): return f'Unknown Number ({s})'
    return s
ids=lambda s:set(map(int,s.split()))
DROP=ids('138 161 219 255 370 396 174 119 179 188 231 246 363 475 542 592 465 242 359 297 190 523 582 32 20 81 1 66 96 132 144 166 167 191 215 237 350 387 540 553 562 85 68 298 496 43')
SAFE=ids('28 299 554 358 412 458 462 580 35 134 253 275 500 550 590 184 279 291 338 395 534 581 587 77 343')
SUSP=ids('427 26 155 170 229 241 245 455 312 537 310 473 126 135 271 332 337 391 561 599 472 509 226 488 52 494 555 435 423 528 598 149 55 99 121 122 367')
SCAM=ids('76 187 221 305 436 516 408 171 422')
REAL=re.compile(r'withheld before release',re.I)
A={'safe':{'en':{'otp':['This is a normal OTP message. Use the code only if you requested it, and do not share it with anyone.'],'order':['This looks like a routine order update. You can also track it in the shopping app.','This looks like a normal delivery message. Check the order in your app and pay only what it shows.'],'money':['This looks like a routine account or bill message. Check the details in the official app if you need to.','This is an ordinary payment update. If something looks wrong, use the number on your card or bill.'],'appt':['This looks like a normal appointment or booking message. Reply or check your booking if the time does not suit you.'],'else':['This looks like an ordinary message. Reply as you normally would.','Nothing here looks risky. You can reply if you know what it is about.']},
 'hi':{'otp':['Yeh normal OTP message hai. Code tabhi use karein jab aapne khud request kiya ho, aur kisi se share na karein.'],'order':['Yeh normal delivery update lagta hai. Order ka status apni shopping app mein dekh sakte hain.'],'money':['Yeh normal payment ya bill ka message lagta hai. Details official app mein check kar sakte hain.'],'appt':['Yeh normal appointment ka message lagta hai. Time theek na ho toh reply karke badal lein.'],'else':['Yeh normal message lagta hai. Aap aaram se reply kar sakte hain.','Is message mein kuch risky nahi hai. Jaise normally reply karte hain waise karein.']}},
 'suspicious':{'en':{'job_task':['Check the opening on the company\'s official website before replying. Do not pay any fee or send ID documents.'],'family_emergency':['Call this person on the number you already have before sending any money.'],'delivery':['Check the order in the official shopping app instead of using the link or number in this message.'],'lottery_prize':['Do not enter personal or bank details for a reward. Check the offer on the company\'s official website first.'],'other':['Confirm this with the sender or the company through a contact you already trust before you click or pay.','Do not act on this message alone. Check it on the official website or app first.']},
 'hi':{'job_task':['Reply karne se pehle company ki official website par job check karein. Koi fee ya ID documents na bhejein.'],'family_emergency':['Paise bhejne se pehle unke purane number par call karke confirm karein.'],'delivery':['Link ke bajaye order ka status official shopping app mein check karein.'],'lottery_prize':['Reward ke liye personal ya bank details na dein. Pehle company ki official website par offer check karein.'],'other':['Click ya payment karne se pehle sender ko kisi jaane hue number par call karke confirm karein.','Sirf is message par bharosa na karein. Pehle official app ya website par check karein.']}},
 'scam':{'upi_refund':['You never need a UPI PIN, OTP or link to receive money. Check the refund in your official UPI app, and if you have lost money call 1930 or report at cybercrime.gov.in.','Do not click, pay or share your PIN. Check your bank statement in the official app, and report any loss on 1930 or at cybercrime.gov.in.'],
 'digital_arrest':['There is no such thing as a digital arrest, and police do not ask for money on calls. Disconnect, and report it on 1930 or at cybercrime.gov.in.','End the call and do not send money or documents. Check with your local police station, and report this on 1930 or at cybercrime.gov.in.'],
 'loan_app':['Do not pay a fee or give the app access to your contacts and photos. Use only lenders listed on the official RBI website, and report threats or losses on 1930 or at cybercrime.gov.in.'],
 'electricity_bill':['Do not use the link or number in this message. Check your bill in the electricity company\'s official app, and if you have lost money call 1930 or report at cybercrime.gov.in.']}}
def advice(lab,ty,m,i):
    L='hi' if hi(m) else 'en'
    if lab=='scam': v=A['scam'].get(ty) if L=='en' else None
    elif lab=='safe':
        k='otp' if re.search(r'\botp\b',m,re.I) else 'appt' if re.search('appointment|interview|ticket|pnr|boarding|books are due',m,re.I) else 'order' if re.search(r'order|deliver|shipp|track|parcel',m,re.I) else 'money' if re.search(r'rs\.?\s?\d|₹|bill|payment|account|premium|statement|units|credit|bank|charges',m,re.I) else 'else'; v=A['safe'][L][k]
    else: v=A['suspicious'][L].get(ty,A['suspicious'][L]['other'])
    return v[i%len(v)] if v else None
log=[];rows=[]
for l in open(sys.argv[2],encoding='utf-8'):
    r=json.loads(l);o=json.loads(r['completion']);b=r['prompt'].split('\n\nChannel: ',1)[1];ch,b=b.split('\nSender: ',1);s,m=b.split('\nMessage: ',1);i=r['source_row']
    if i in(413,569): o=dict(label='safe',scam_type='none',red_flags=[],advice=A['safe']['hi']['else'][i%2]);log.append(dict(batch=1,id=i,action='changed',reason='new-number message asking for nothing -> safe, to match batch 2'))
    rows.append(dict(batch=1,id=i,channel=ch,sender=send(s),message=m,tpl=0,**o))
for x in json.load(open(sys.argv[1],encoding='utf-8')):
    i=x['id'];raw=x['message'];m=re.sub(r'\s*Classify the message below as scam.*$','',raw,flags=re.S).strip();s=x['sender'].strip()
    lab,ty=x['label'].strip().lower(),x['scam_type'].strip().lower();old=lab
    def d(w): log.append(dict(batch=2,id=i,action='dropped',reason=w,label=lab,message=m))
    if i in DROP: d('unnatural, unclear or only asks about a scam');continue
    if REAL.search(m+' '+s): d('names a loan app or company that may be real');continue
    if re.search('fake|scam|fraud|phish',s,re.I): d('sender name gives away the answer');continue
    if i in SAFE: lab,ty='safe','none'
    if i in SUSP:
        lab='suspicious'
        if i==427: ty,x['red_flags']='family_emergency',['mera wallet ghar pe reh gaya','UPI me 500 bucks']
    if i in SCAM: lab='scam'
    if lab=='safe': ty='none'
    m=fixurl(mask(m));fl=[] if lab=='safe' else [f for f in (fixurl(mask(f)) for f in x['red_flags']) if norm(f) and norm(f) in norm(m)][:3]
    if lab!='safe' and not fl: d('no red flag quoted from the message');continue
    adv=x['advice'].strip();tpl=0
    if hi(m)!=hi(adv) or lab!=old or (lab!='scam' and re.search('1930|cybercrime|fake|scam|suspicious',adv,re.I)) or (lab=='scam' and '1930' not in adv):
        n=advice(lab,ty,m,i)
        if n is None: d('advice in the wrong language');continue
        adv,tpl=n,1
    if lab!=old: log.append(dict(batch=2,id=i,action='changed',reason=f'{old}->{lab}',message=m))
    if tpl: log.append(dict(batch=2,id=i,action='changed',reason='advice replaced with standard advice in the message language'))
    rows.append(dict(batch=2,id=i,channel=x['channel'],sender=send(s),message=m,label=lab,scam_type=ty,red_flags=fl,advice=adv,tpl=tpl))
U=lambda r:r['sender'].startswith('Unknown Number');K=lambda r:bool(URL.search(r['message']));H=lambda r:hi(r['message'])
def sh(t):
    t=re.sub(r'\S*example\S*',' link ',t.lower());w=re.sub(r'[^a-z\u0900-\u097f ]+',' ',re.sub(r'[\dx₹]{2,}',' ',t)).split()
    return set(zip(w,w[1:])) or set(w)
rare={'digital_arrest':0,'upi_refund':0,'electricity_bill':1,'loan_app':1}
rows.sort(key=lambda r:({'safe':0,'suspicious':1,'scam':2}[r['label']],rare.get(r['scam_type'],2),U(r),r['tpl'],r['batch'],r['id']))
kept=[]
for r in rows:
    r['sh']=sh(r['message'])
    j=next((k for k in kept if len(r['sh']&k['sh'])/max(1,len(r['sh']|k['sh']))>=.5),None)
    if j: log.append(dict(batch=r['batch'],id=r['id'],action='dropped',reason=f"near-duplicate of batch {j['batch']} row {j['id']}",label=r['label'],message=r['message']))
    else: kept.append(r)
def stat(R,t):
    print(f'\n{t}: {len(R)}');
    for l in('scam','suspicious','safe'):
        z=[r for r in R if r['label']==l];n=max(1,len(z));print(f"  {l:10} {len(z):4} ({len(z)/len(R):.0%})  unknown {sum(map(U,z))/n:.0%}  link {sum(map(K,z))/n:.0%}  Hinglish {sum(map(H,z))/n:.0%}  std-advice {sum(r['tpl'] for r in z)}")
stat(kept,'All clean rows')
non=[r for r in kept if r['label']!='scam'];sc=[r for r in kept if r['label']=='scam']
tgt=round(len(non)*45/55);pu=sum(map(U,non))/len(non);pk=sum(map(K,non))/len(non);ph=sum(map(H,non))/len(non)
random.seed(42);random.shuffle(sc);sel=[];cnt=C.Counter();st=C.Counter()
# greedy: spread scam types, and match non-scam rows on sender, link and language
while len(sel)<tgt and sc:
    n=len(sel)+1
    def cost(r): return 3*abs((st['u']+U(r))/n-pu)+3*abs((st['k']+K(r))/n-pk)+3*abs((st['h']+H(r))/n-ph)+cnt[r['scam_type']]/tgt*4+(.02*r['tpl'])
    r=min(sc,key=cost);sc.remove(r);sel.append(r);cnt[r['scam_type']]+=1;st['u']+=U(r);st['k']+=K(r);st['h']+=H(r)
for r in sc: log.append(dict(batch=r['batch'],id=r['id'],action='left out',reason='clean, but left out to balance the labels',label='scam',message=r['message']))
fin=non+sel;stat(fin,'Balanced set');print(C.Counter(r['scam_type'] for r in fin),'from batch',C.Counter(r['batch'] for r in fin))
random.shuffle(fin);test=[]
for l in('scam','suspicious','safe'):
    z=[r for r in fin if r['label']==l];test+=z[:round(len(z)*.15)]
train=[r for r in fin if r not in test];stat(train,'Train');stat(test,'Test (held out)')
INS='''Classify the message below as scam, suspicious or safe. Reply with only a JSON object with the keys label, scam_type, red_flags and advice. red_flags holds up to 3 phrases quoted from the message. Write advice in the language of the message.'''
os.makedirs(sys.argv[3],exist_ok=True)
for n,R in(('train',train),('test',test)):
    with open(f'{sys.argv[3]}/{n}.jsonl','w',encoding='utf-8') as f:
        for r in R: f.write(json.dumps(dict(prompt=f"{INS}\n\nChannel: {r['channel']}\nSender: {r['sender']}\nMessage: {r['message']}",completion=json.dumps({a:r[a] for a in('label','scam_type','red_flags','advice')},ensure_ascii=False),source_row=r['batch']*10000+r['id']),ensure_ascii=False)+'\n')
with open(sys.argv[3]+'/merge_log.jsonl','w',encoding='utf-8') as f:
    for l in log: f.write(json.dumps(l,ensure_ascii=False)+'\n')
print('\nbatch 2 log',C.Counter(re.sub(r'batch \d row \d+','another row',l['reason']) for l in log if l['batch']==2))
