import urllib.request, re, sys, os
H={"User-Agent":"NorthVelocityGroup-StatusEngine/1.0 (+https://northvelocitygroup.com/status/)","Accept":"application/json, application/xml, text/xml, */*"}
N=int(os.environ.get("N","300"))
for u in open('.github/probe/urls.txt').read().split():
    try:
        r=urllib.request.urlopen(urllib.request.Request(u,headers=H),timeout=25)
        b=r.read(); t=b.decode('utf-8','replace')
        print(f"OK {r.status} {u} -> {r.geturl()} [{r.headers.get('content-type')}] {len(b)}B")
        print("   ", re.sub(r'\s+',' ',t[:N]))
        if 'html' in (r.headers.get('content-type') or ''):
            print("    hints:", sorted(set(re.findall(r'''["'(]((?:https?:)?/?/?[\w./-]*(?:api/v\d[\w./-]*|\.json|\.rss|\.atom|/rss|/feed|status[\w./-]*)[\w./?=&-]*)''',t)))[:25])
    except Exception as e:
        print(f"ERR {u} {type(e).__name__} {getattr(e,'code','')} {e}")
