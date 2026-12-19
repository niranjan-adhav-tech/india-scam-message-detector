"""Pull channel / sender / message out of every raw prompt, whatever its layout."""
import sys,os,collections as C,re,json
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding='utf-8')
from common import load,comp,hi
OQ='"“\'‘';CQ='"”\'’'
def strip_tail(m):
    m=re.sub(r'\n\s*\n\s*(?:please\s+)?(?:analy[sz]e|classify|identify|provide|is this|tell me|return|output|determine|assess|evaluate)\b.*$','',m,flags=re.I|re.S).strip()
    if len(m)>1 and m[0] in OQ and m[-1] in CQ: m=m[1:-1].strip()
    elif m and m[0] in '"“' and not re.search('["”]',m[1:]): m=m[1:].strip()
    return m
def extract(p):
    p=p.replace('\\n','\n').replace('**','').strip()
    c=re.search(r'channel\s*:\s*(sms|whatsapp)',p,re.I) or re.search(r'\b(sms|whatsapp)\b',p,re.I)
    ch=('SMS' if c[1].lower()=='sms' else 'WhatsApp') if c else None
    # A: header lines
    s=re.search(r'^[^\n"“]{0,25}?\b(?:sender(?: type)?|from)\s*:\s*([^\n]+)\n',p,re.I|re.M)
    if s:
        rest=p[s.end():].strip()
        m=re.search(r'^(?:message|text|content|body)(?: content| text)?\s*:\s*(.+)',rest,re.I|re.S|re.M)
        return 'lines',ch,s[1].strip(),strip_tail(m[1] if m else rest)
    # B: "SMS from X: message" from the start
    s=re.match(r'(?:an?\s+)?(?:sms|whatsapp)(?: message)?\s+from\s*:?\s+(.{2,70}?)\s*:\s+(.{25,})$',p,re.I|re.S)
    if s: return 'inline',ch,s[1].strip(),strip_tail(s[2])
    # C: prose with the message quoted after a colon / cue
    best=None
    for q in re.finditer(r'(?:[:,.]|\btext|\bmessage|\breads?|\bsays?|\bstates?|\bstating|\bsaying)\s*(["“\'‘])',p,re.I):
        o=q[1];cl={'"':'"','“':'”',"'":"'",'‘':'’'}[o]
        for e in re.finditer(re.escape(cl)+r'(?!\w)',p[q.end():]):
            t=p[q.end():q.end()+e.start()]
            if len(t)>=20:
                if best is None or len(t)>len(best[1]): best=(q.start(),t)
                break
    if best:
        pre=p[:best[0]]
        n=re.findall(r"""['"‘“]([^'"‘’“”]{2,40})['"’”]""",pre)
        unk=re.search(r'unknown|unsaved|unfamiliar|unregistered|random number|\+91',pre,re.I)
        sv=re.search(r'saved|known contact|friend|brother|colleague',pre,re.I)
        hd=re.search(r'business header|header',pre,re.I)
        nm=n[-1] if n else None
        snd='Unknown Number'+(f' ({nm})' if nm else '') if unk else (f'{nm} (Saved Contact)' if sv and nm else 'Saved Contact' if sv else f'{nm} (Business Header)' if nm else 'Business Header' if hd else None)
        return 'prose',ch,snd,best[1].strip()
    return 'none',ch,None,None
if __name__=='__main__':
    R=load(sys.argv[1]);out=[]
    for i,r in enumerate(R):
        o=comp(r['enhanced_completion']);k,ch,s,m=extract(r['enhanced_prompt'])
        out.append(dict(id=i,kind=k,channel=ch,sender=s,message=m,prompt=r['enhanced_prompt'],**o))
    json.dump(out,open(sys.argv[2],'w',encoding='utf-8'),ensure_ascii=False,indent=0)
    print(C.Counter((x['kind'],x['label']) for x in out)); print('no sender',sum(not x['sender'] for x in out),'no channel',sum(not x['channel'] for x in out))
    for k in ('none','prose','inline'):
        z=[x for x in out if x['kind']==k];print('\n==',k,len(z))
        for x in z[::max(1,len(z)//14)]: print(x['id'],x['label'],'|',x['sender'],'|',(x['message'] or 'RAW '+x['prompt'])[:260].replace('\n',' / '))
    print('\nodd:')
    for x in out:
        if x['message'] and re.search(r'json|classif|red flag|safety advice|scam type',x['message'],re.I): print(x['id'],x['label'],x['message'][:250].replace('\n',' / '))
    # every non-scam row, in full, for hand review
    print('\nREVIEW')
    for x in out:
        if str(x['label']).lower()!='scam': print(x['id'],str(x['label']).upper()[:4],(x['channel'] or '?')[0],'|',x['sender'],'|',re.sub(r'\s+',' ',x['message'] or 'RAW '+x['prompt'])[:330])
