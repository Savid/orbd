#!/usr/bin/env python3
# Writes how-orbd-works-light.svg and how-orbd-works-dark.svg into the current directory. All times are seconds on one clock of T seconds.
# The opening (overview, then what an orb is) was put in front later: kf() moves every time after 1.2 back by D.
# Pass raw=True for times on the final clock.
D=6; T=25; PLACE,SLEEP,WAKE,MOVE,END=1.4,7.2,12.4,17.8,23.6
css=[]
def kf(n,steps,extra='',raw=False):
    "steps: (second, css). The last state holds until the end."
    if not raw: steps=[(t+D if t>1.2 else t,c) for t,c in steps]
    s=''.join(f'{t/(T+D)*100:.2f}%{{{c}}}' for t,c in steps)
    css.append(f'.{n}{{animation-name:{n};{extra}}}@keyframes {n}{{{s}}}')
def op(n,pts,extra='',raw=False): kf(n,[(t,f'opacity:{o}') for t,o in pts],extra,raw)
def focus(n,beats,low=.09):
    "Full in the overview and in its own beats, faded back in the others."
    pts=[(0,1)];cur=1
    for i,b in enumerate((PLACE,SLEEP,WAKE,MOVE)):
        new=1 if i in beats else low
        if new!=cur: pts+=[(b,cur),(b+.6,new)]
        cur=new
    if cur!=1: pts+=[(END,cur),(END+.6,1)]
    op(n,pts+[(T,1)])
focus('f-thread',{0,1,2}); focus('f-coord',{0,2}); focus('f-h1',{0,1,3}); focus('f-h2',{0}); focus('f-h3',{0,2,3}); focus('f-store',{1,2,3})
focus('f-p1',{1,3}); focus('f-p2',set()); focus('f-p3',{2,3}); focus('f-w1',{0}); focus('f-w3',{0,2})
# headline words and captions, on the final clock
ORB=2.4; L=T+D; starts=[ORB]+[x+D for x in (PLACE,SLEEP,WAKE,MOVE)]; ends=starts[1:]+[END+D]
for i,(a,b) in enumerate(zip(starts,ends)):
    p=[(0,1),(ORB,1)]
    if i: p+=[(ORB+.4,.25),(a,.25),(a+.4,1)]
    if i<4: p+=[(b,1),(b+.4,.25),(END+D,.25)]
    op(f'n{i}',p+[(END+D+.5,1),(L,1)],raw=True)
    op(f'c{i}',[(0,0),(a+.2,0),(a+.6,1),(b-.1,1),(b+.2,0),(L,0)],raw=True)
    kf(f'u{i}',[(0,'transform:scaleX(0);opacity:1'),(a,'transform:scaleX(0);opacity:1;animation-timing-function:linear'),(b-.1,'transform:none;opacity:1'),(b+.3,'transform:none;opacity:0'),(L,'transform:none;opacity:0')],raw=True)
op('cx',[(0,1),(ORB-.1,1),(ORB+.2,0),(END+D+.2,0),(END+D+.6,1),(L,1)],raw=True)
# the opening scene: a thread on the left, its computer on the right
op('stage',[(0,1),(ORB,1),(ORB+.4,0),(7.4,0),(7.9,1),(L,1)],raw=True)
op('intro',[(0,0),(ORB+.3,0),(ORB+.7,1),(7.1,1),(7.45,0),(L,0)],raw=True)
def pop(n,t): kf(n,[(0,'transform:translateY(12px);opacity:0'),(t,'transform:translateY(12px);opacity:0'),(t+.4,'transform:none;opacity:1'),(7.8,'transform:none;opacity:1'),(7.9,'transform:none;opacity:0'),(L,'transform:none;opacity:0')],raw=True)
pop('i1',3.1); pop('i2',3.6); pop('i3',4.2); pop('i4',4.8); pop('i5',5.4); pop('i6',5.9)
# thread: lit while it talks
op('lit',[(0,1),(1.21,1),(1.4,0),(2.3,0),(2.6,1),(7.9,1),(8.5,0),(13,0),(13.3,1),(T,1)])
def draw(n,on,off,d=.55):
    "A line that draws itself at each of the times in on, and fades at the matching off."
    s=[(0,'stroke-dashoffset:1;opacity:0')]
    for a,b in zip(on,off): s+=[(a-.01,'stroke-dashoffset:1;opacity:0'),(a,'stroke-dashoffset:1;opacity:1'),(a+d,'stroke-dashoffset:0;opacity:1'),(b,'stroke-dashoffset:0;opacity:1'),(b+.4,'stroke-dashoffset:0;opacity:0')]
    kf(n,s+[(T,'stroke-dashoffset:0;opacity:0')])
draw('l0',[2.6,13.3],[6.2,16.6],.35); draw('l2',[3.1],[4.0]); draw('l1',[4.5],[6.2]); draw('l3',[13.8],[16.6])
kf('no',[(0,'transform:none'),(3.65,'transform:none')]+[(3.65+.09*i,f'transform:translateX({x}px)') for i,x in enumerate((-7,6,-4,2),1)]+[(4.15,'transform:none'),(T,'transform:none')])
op('ring2',[(0,0),(3.55,0),(3.7,1),(4.1,1),(4.5,0),(T,0)])
op('ring1',[(0,0),(4.9,0),(5.1,1),(6.4,1),(6.9,0),(18.4,0),(18.8,1),(23,1),(23.5,0),(T,0)])
op('ring3',[(0,0),(14.2,0),(14.4,1),(17,1),(17.5,0),(T,0)])
# the orb: outer = where it is, inner = how large
X=580; DOWN=182
Z='transform:translate(0,0)'; S1=f'transform:translate(0,{DOWN}px)'; S3=f'transform:translate({X}px,{DOWN}px)'; H3=f'transform:translate({X}px,0)'
kf('go',[(0,Z),(9.3,Z),(10.4,S1),(14.4,S1),(15.2,S3),(16.1,H3),(19.5,H3),(20.3,S3),(21.1,S1),(21.9,Z),(T,Z)])
big,small,none='transform:none','transform:scale(.74)','transform:scale(0)'
kf('size',[(0,big),(1.21,big),(1.4,none),(5.05,none),(5.4,'transform:scale(1.14)'),(5.65,big),(8.6,big),(9.2,small),(16.1,small),(16.5,big),(18.8,big),(19.4,small),(21.9,small),(22.3,big),(T,big)])
op('awake',[(0,1),(8.6,1),(9.1,0),(16.2,0),(16.5,1),(18.8,1),(19.3,0),(22,0),(22.3,1),(T,1)])
kf('horn',[(0,big),(8.5,big),(8.9,none),(16.4,none),(16.7,'transform:scale(1.35)'),(16.95,big),(18.7,big),(19.1,none),(22.2,none),(22.5,'transform:scale(1.35)'),(22.75,big),(T,big)])
g0,g1='transform:scaleX(0)','transform:scaleX(.5)'
kf('g1',[(0,g1),(1.21,g1),(1.4,g0),(5.1,g0),(5.7,g1),(9.3,g1),(9.9,g0),(21.5,g0),(22.1,g1),(T,g1)])
kf('g3',[(0,g0),(15.7,g0),(16.3,g1),(19.5,g1),(20.1,g0),(T,g0)])
def host(i,x,slots,cls):
    c=x+125
    s=f'<g class="k f-h{i}"><g class="{cls}"><rect class="card" x="{x+1}" y="313" width="248" height="142" rx="18"/><rect class="k ring{i} ring" x="{x+1}" y="313" width="248" height="142" rx="18"/>\n  <text class="name" x="{x+22}" y="350">host-{i}</text><rect class="rail" x="{x+142}" y="337" width="86" height="8" rx="4"/>'
    s+=f'<rect class="fill" x="{x+142}" y="337" width="86" height="8" rx="4"/>' if slots else f'<rect class="k fill g{i}" x="{x+142}" y="337" width="86" height="8" rx="4"/>'
    s+=f'\n  <circle class="slot" cx="{c-52}" cy="408" r="31"/><circle class="slot" cx="{c+52}" cy="408" r="31"/>'
    for l,dx in slots: s+=f'<g class="{l}" transform="translate({c+dx} 408)"><use href="#horns"/><circle r="27"/><text class="let" y="10">{l}</text></g>'
    return s+'</g></g>'
words=['orb','place','sleep','wake','move']; caps=['Amp is a coding agent. An orb is the computer it works on.','orbd puts it on a host with room.','A quiet orb sleeps in the store. Its room is free.','A new message wakes it on any host with room.','Or you move it to the host you choose.']
xs=[0,170,340,510,680]
head=''.join(f'<g><text class="k word n{i}" x="{x}" y="34">{w}</text><rect class="rail" x="{x}" y="50" width="150" height="4" rx="2"/><rect class="k bar u{i}" x="{x}" y="50" width="150" height="4" rx="2"/></g>\n' for i,(x,w) in enumerate(zip(xs,words)))
head+='<text class="k cap cx title" x="415" y="101">orbd runs Amp orbs on your own machines</text>\n'+''.join(f'<text class="k cap c c{i}" x="415" y="100">{c}</text>\n' for i,c in enumerate(caps))
W1='M415 260V270Q415 286 399 286H141Q125 286 125 302V313'; W2='M415 260V313'; W3='M415 260V270Q415 286 431 286H689Q705 286 705 302V313'
def pipe(i,x): return f'<path class="k f-p{i} pipe" d="M{x} 456V553"/>'
ln=lambda i,y,t,c='':f'<text class="k i{i} mono {c}" x="420" y="{y}">{t}</text>'
intro=f'''<!-- what an orb is: a thread, and the computer it works on -->
<g class="k intro"><g transform="translate(0 34)">
  <g class="A"><rect class="pill on" x="2" y="196" width="150" height="50" rx="25"/><text class="mid t-on" x="77" y="229">thread A</text></g>
  <g class="k i1"><rect class="say" x="0" y="272" width="232" height="60" rx="18"/><text x="24" y="311">Fix the tests</text></g>
  <g class="k i6"><rect class="say" x="0" y="350" width="140" height="60" rx="18"/><text x="24" y="389">Done.</text></g>
  <g class="k i2"><path class="sig2" d="M250 302H372"/><rect class="card" x="374" y="196" width="454" height="270" rx="20"/><path class="wire" d="M374 278H828"/>
    <g class="A" transform="translate(426 240)"><use href="#horns"/><circle r="27"/><text class="let" y="10">A</text></g><text x="474" y="249">orb A</text></g>
  {ln(3,330,'$ git clone your-repo')}{ln(4,378,'$ run the tests')}{ln(5,426,'tests pass','ok')}
</g></g>
'''
body=f'''{head}{intro}<g class="k stage">
<!-- control: thread, coordinator, wires -->
<g class="k f-thread"><path class="wire" d="M415 180V208"/></g>
<path class="k f-w1 wire" d="{W1}"/><path class="k f-h2 wire" d="{W2}"/><path class="k f-w3 wire" d="{W3}"/>
<path class="k l0 sig A" pathLength="1" d="M415 180V208"/><path class="k l1 sig A" pathLength="1" d="{W1}"/><path class="k l2 sig" pathLength="1" d="{W2}"/><path class="k l3 sig A" pathLength="1" d="{W3}"/>
<g class="k f-thread A"><rect class="pill" x="316" y="129" width="198" height="50" rx="25"/><rect class="k lit pill on" x="316" y="129" width="198" height="50" rx="25"/><text class="mid t-off" x="415" y="162">thread A</text><text class="k lit mid t-on" x="415" y="162">thread A</text></g>
<g class="k f-coord"><rect class="coord" x="290" y="208" width="250" height="52" rx="14"/><text class="mid t-coord" x="415" y="242">orbd coordinator</text></g>

<!-- data: hosts, pipes, store -->
{pipe(1,177)}{pipe(2,467)}{pipe(3,757)}
<g class="k f-store"><rect class="store" x="1.5" y="553" width="827" height="76" rx="18"/><text class="mid name" x="415" y="664">object store <tspan class="soft">(optional)</tspan></text></g>
{host(1,0,[],'')}
{host(2,290,[('B',-52),('C',52)],'k no')}
{host(3,580,[],'')}

<!-- orb A, the one that travels -->
<g transform="translate(177 408)" class="A"><g class="k go"><g class="k size">
  <circle class="shell" r="26"/><g class="hoop" transform="rotate(-18)"><path class="far" d="M0-26A11 26 0 0 0 0 26M-26 0A26 10 0 0 1 26 0"/><path d="M0-26A11 26 0 0 1 0 26M-26 0A26 10 0 0 0 26 0"/></g>
  <g class="k horn"><use href="#horns"/></g><g class="k awake"><circle r="27.5"/><text class="let" y="10">A</text></g>
</g></g></g></g>'''
pal={'light':'--ink:#1f2328;--mute:#59636e;--card:#f6f8fa;--edge:#cdd5de;--slot:#e6eaef;--back:#fff;--on:#fff;--a:#e5482d;--b:#3a5bef;--c3:#0b8a86','dark':'--ink:#f0f6fc;--mute:#9198a1;--card:#151b23;--edge:#3d444d;--slot:#232a33;--back:#0d1117;--on:#0d1117;--a:#ff7a5c;--b:#7d9dff;--c3:#3cc9bd'}
nl='\n  '
for th,p in pal.items():
    open(f'how-orbd-works-{th}.svg','w').write(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 830 676" role="img" aria-labelledby="t d">
<title id="t">How orbd works</title>
<desc id="d">orbd runs Amp orbs on your own machines. Amp is a coding agent, and an orb is the computer one of its threads works on. Place: the coordinator passes over a full host and starts orb A for thread A on one with room. Sleep: the quiet orb goes to the object store and its room is free. Wake: another host brings it back. Move: it goes by way of the store to the host you choose.</desc>
<!-- Written by how-orbd-works.py. One clock of {T+D} s; .f-* fades what is not in focus. -->
<style>
  svg{{{p}}}
  text{{font:600 26px -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;fill:var(--ink)}}
  .A{{--c:var(--a);fill:var(--c)}}.B{{--c:var(--b);fill:var(--c)}}.C{{--c:var(--c3);fill:var(--c)}}
  .word{{font-size:32px;font-weight:700}}.cap{{font-weight:500;fill:var(--mute);text-anchor:middle}}.c,.intro{{opacity:0}}.title{{font-size:32px;font-weight:700;fill:var(--ink)}}.mono{{font:500 25px ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}}.ok{{fill:var(--c3)}}.say{{fill:var(--slot)}}.sig2{{fill:none;stroke:var(--a);stroke-width:4;stroke-linecap:round;stroke-dasharray:.1 12}}.mid,.let{{text-anchor:middle}}.soft{{font-weight:400;fill:var(--mute)}}
  .let{{font-size:28px;font-weight:700;fill:var(--on)}}.t-off{{fill:var(--c)}}.t-on{{fill:var(--on)}}.t-coord{{fill:var(--back)}}
  .card{{fill:var(--card);stroke:var(--edge);stroke-width:2}}.ring{{fill:none;stroke:var(--a);stroke-width:3;opacity:0}}.ring2{{stroke:var(--mute)}}
  .rail,.slot{{fill:var(--slot)}}.fill{{fill:var(--mute)}}.bar{{fill:var(--ink);opacity:0}}.g3{{transform:scaleX(0)}}.g1{{transform:scaleX(.5)}}
  .pill{{fill:var(--back);stroke:var(--c);stroke-width:2.5}}.on{{fill:var(--c)}}.coord{{fill:var(--ink)}}
  .wire{{fill:none;stroke:var(--edge);stroke-width:2.5}}.sig{{fill:none;stroke:var(--c,var(--mute));stroke-width:5;stroke-linejoin:round;stroke-dasharray:1;opacity:0}}
  .pipe{{fill:none;stroke:var(--slot);stroke-width:20}}.store{{fill:var(--card);stroke:var(--mute);stroke-width:2.5;stroke-dasharray:9 7}}
  .shell{{fill:var(--back);stroke:var(--c);stroke-width:3.5}}.hoop{{fill:none;stroke:var(--c);stroke-width:3}}.far{{opacity:.35}}
  .bar,.fill{{transform-box:fill-box;transform-origin:left}}.horn{{transform-origin:0 -14px}}
  @media (prefers-reduced-motion:no-preference){{
  .k{{animation-duration:{T+D}s;animation-iteration-count:infinite;animation-timing-function:cubic-bezier(.6,0,.2,1)}}
  {nl.join(css)}
  }}
</style>
<defs><g id="horns"><path id="hr" d="M10.5-24Q18.5-26.5 18.5-37 28-27 23-13Z"/><use href="#hr" transform="scale(-1 1)"/></g></defs>
{body}
</svg>
''')
