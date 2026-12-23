// One instance per connection. exchange(endpoint, Uint8Array) -> Promise<Uint8Array>.
const bytes = s => typeof s === 'string' ? Uint8Array.from(unescape(encodeURIComponent(s)), c=>c.charCodeAt(0)) : new Uint8Array(s)
const pair = (a,b) => {a=bytes(a); if(a.length>255) throw Error('field too long');return Uint8Array.from([a.length,...a,...bytes(b)])}
const wait = ms => new Promise(r=>setTimeout(r,ms))
function client(w,exchange,random){
  let busy=false,ready=false
  function call(op,input=new Uint8Array()){
    if(input.length>4096) throw Error('frame too long')
    const ptr=w.buffer()
    new Uint8Array(w.memory.buffer,ptr,input.length).set(input)
    const n=w.run(op,input.length)
    if(n<0) throw Error('SEC2: '+['','bad state','invalid or truncated response','authentication failed','invalid input','nonce rejected'][-n])
    const view=new Uint8Array(w.memory.buffer,ptr,n),out=view.slice();view.fill(0);return out
  }
  async function locked(fn,initial=false){
    if(busy||(!initial&&!ready))throw Error('busy or not authenticated')
    busy=true
    try{return await fn()}catch(err){ready=false;call(0);throw err}finally{busy=false}
  }
  async function request(op,input){
    const frame=call(op,input)
    const response=await exchange(op<20?'prov-scan':'prov-config',frame)
    return JSON.parse(String.fromCharCode(...call(op+1,response)))
  }
  return {
    connect:(username,pop)=>locked(async()=>{
      ready=false
      const entropy=await random()
      if(!(entropy instanceof Uint8Array)||entropy.length!==32||!username||!pop)throw Error('invalid initialization')
      const data=Uint8Array.from([...entropy,...pair(username,pop)]);entropy.fill(0)
      const hello=call(1,data);data.fill(0)
      const proof=call(2,await exchange('prov-session',hello))
      call(3,await exchange('prov-session',proof));ready=true
    },true),
    scan:()=>locked(async()=>{
      await request(10)
      for(let n=0;n<60;n++){
        const s=await request(12)
        if(s.done){const aps=[];for(let i=0;i<Math.min(s.count,128);i++)aps.push(...await request(14,Uint8Array.of(i&255,i>>8)));return aps}
        await wait(500)
      }throw Error('scan timeout')
    }),
    // ssid may be a byte array returned by scan. state: 0 connected, 1 connecting, 2 disconnected, 3 failed.
    provision:(ssid,password,progress=()=>{})=>locked(async()=>{
      const data=pair(ssid,password)
      try{await request(22,data)}finally{data.fill(0)}
      await request(24)
      const started=Date.now()
      while(Date.now()-started<75000){
        await wait(750)
        const s=await request(20)
        if(s.state===0||s.state===3)return s
        progress(s,Math.floor((Date.now()-started)/1000))
      }
      throw Error('等待设备联网超时，未收到最终结果。请检查 Wi-Fi 密码和信号')
    }),
    reset(){if(busy)throw Error('busy');ready=false;call(0)}
  }
}
module.exports=client
