"""Grade a burst check of rca-policy-stream-v1: grade.py out.log overflow.log"""
import ast,collections,re,sys
iv=0; P=collections.defaultdict(dict); X=collections.defaultdict(dict); N=collections.Counter()
for l in open(sys.argv[1]):
    if m:=re.match(r'--- t\+(\d+)',l): iv=int(m[1]); continue
    if m:=re.match(r'\s+(worker\d) (\S+) (\d+) p50 \S+ p95 (\S+) ',l):
        w,c,n,v=m[1],m[2],int(m[3]),float(m[4]); D=X if c in('exec','exit') else P
        D[w][iv]=max(D[w].get(iv,0),v)
        if iv>60: N[w]+=n
for w in sorted(P):
    late=lambda D:[v for t,v in sorted(D[w].items()) if t>60]
    print(w,'policy p95 per interval (worst category):',late(P),'| lifecycle:',late(X))
O=[l.split(' ',1) for l in open(sys.argv[2]) if l[0].isdigit()]; O=[(float(a),ast.literal_eval(b)) for a,b in O]
O=[o for o in O if o[0]>=O[0][0]+60]
for w in sorted(P):
    d=O[-1][1][w]-O[0][1][w]; print(w,'dropped by the sensor after 60 s:',int(d),'stored:',N[w],'share %.4f %%'%(100*d/max(N[w],1)))
g=lambda D:all(v<=2 for w in D for t,v in D[w].items() if t>60)
print('intervals after 60 s:',len([t for t in next(iter(P.values())) if t>60]),'P_lag',g(P),'P_exec',g(X),'P_drop',all(O[-1][1][w]-O[0][1][w]<=.001*N[w] for w in P))
