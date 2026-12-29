import math, wave, struct
SR=44100
def env(t, dur, attack=0.012, release=0.06):
    a = min(1.0, t/attack)
    r = min(1.0, max(0.0, (dur - t)/release))
    return a * r
def write(name, samples):
    with wave.open(name,'wb') as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(SR)
        w.writeframes(b''.join(struct.pack('<h', int(max(-1,min(1,s))*32767)) for s in samples))
# connect: two-note rising chime, E5 then A5
def note(f, start, dur, total, amp):
    out=[0.0]*int(total*SR)
    for i in range(int(dur*SR)):
        t=i/SR
        e=env(t,dur,0.008,0.05)*math.exp(-t*9)
        s=math.sin(2*math.pi*f*t)+0.18*math.sin(2*math.pi*2*f*t)+0.05*math.sin(2*math.pi*3*f*t)
        j=int(start*SR)+i
        if j < len(out): out[j]+=amp*e*s
    return out
T=0.27
a=note(659.25,0.0,0.16,T,0.22); b=note(880.0,0.09,0.18,T,0.22)
write('connect.wav',[x+y for x,y in zip(a,b)])
# disconnect: soft falling glide A5 -> D5
T=0.26; out=[]; ph=0.0
for i in range(int(T*SR)):
    t=i/SR; f=880*(587.33/880)**(t/T)
    ph+=2*math.pi*f/SR
    e=env(t,T,0.012,0.08)*math.exp(-t*5)
    out.append(0.2*e*(math.sin(ph)+0.12*math.sin(2*ph)))
write('disconnect.wav',out)
