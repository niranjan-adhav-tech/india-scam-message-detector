import json,re
LABELS={'scam','suspicious','safe'}
TYPES=set('kyc_bank upi_refund delivery job_task investment loan_app electricity_bill digital_arrest family_emergency lottery_prize other none'.split())
def load(p): return [json.loads(l) for l in open(p,encoding='utf-8') if l.strip()]
def comp(s):
    s=re.sub(r'^\s*```(?:json)?\s*|\s*```\s*$','',s.strip())
    try: return json.loads(s)
    except Exception: return None
HI=set('hai hain ka ki ke ko aap aapka aapki aapke main mein nahi nahin karein karen kar raha rahe rahi hoga hogi ho gaya gayi gaye se par liye bhai yaar kya kal aaj abhi jaldi turant paise kijiye kijie bhej diya tha thi bhi warna agar toh maine mujhe mera meri humne hum apna apne apni aur koi kripya namaste karo karna wala wale'.split())
def hi(s):
    w=re.findall(r"[a-z]+",s.lower()); n=sum(x in HI for x in w)
    if re.search('[\u0900-\u097f]',s): return True
    return n>=3 or (len(w)>0 and n/len(w)>.12 and n>=2)
Q=re.compile(r"""["“]([^"”]{25,})["”]|(?<!\w)['‘](.{25,}?)['’](?!\w)""",re.S)
def parse(p):
    """-> (kind, channel, sender, message)"""
    ch=re.search(r'channel\**\s*:\s*\**\s*(sms|whatsapp)',p,re.I) or re.search(r'\b(sms|whatsapp)\b',p,re.I)
    ch={'sms':'SMS','whatsapp':'WhatsApp'}[ch[1].lower()] if ch else None
    sm=re.search(r'(?:sender(?: type)?|from)\**\s*:\s*\**\s*([^\n]+)',p,re.I)
    s=sm[1].strip() if sm else None
    m=re.search(r'\b(?:message|text|content|body)\**\s*:\s*\**\s*(.+)',p,re.I|re.S)
    if m and sm: return 'structured',ch,s,m[1].strip()
    if sm and '\n' in p[sm.end():].strip('')[:3]:
        rest=p[sm.end():].strip()
        if len(rest)>25: return 'headed',ch,s,rest
    q=[a or b for a,b in Q.findall(p)]
    if q: return 'quoted',ch,s,max(q,key=len).strip()
    if m: return 'msgonly',ch,s,m[1].strip()
    return 'none',ch,s,None
