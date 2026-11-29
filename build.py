import sys
src=open("src/server.py").read(); html=open("src/index.html").read(); mss=open("src/mss.html").read(); sysp=open("src/system.html").read(); cap=open("src/capture.html").read(); vw=open("src/view.html").read()
bh=open("src/btnhelp.js").read()
nv=open("src/nav.js").read()
html,mss,sysp,cap,vw=[x.replace("/*__BTNHELP__*/",bh).replace("/*__NAV__*/",nv) for x in (html,mss,sysp,cap,vw)]
assert "\'\'\'" not in html and "\'\'\'" not in mss and "\'\'\'" not in sysp and "\'\'\'" not in cap and "\'\'\'" not in vw
out=src.replace('INDEX_HTML = "__INDEX_HTML__"', "INDEX_HTML = r\'\'\'" + html + "\'\'\'")
out=out.replace('MSS_HTML = "__MSS_HTML__"', "MSS_HTML = r\'\'\'" + mss + "\'\'\'")
out=out.replace('SYS_HTML = "__SYS_HTML__"', "SYS_HTML = r\'\'\'" + sysp + "\'\'\'")
out=out.replace('CAP_HTML = "__CAP_HTML__"', "CAP_HTML = r\'\'\'" + cap + "\'\'\'")
out=out.replace('VIEW_HTML = "__VIEW_HTML__"', "VIEW_HTML = r\'\'\'" + vw + "\'\'\'")
open("dist/eosview.py","w").write(out)
