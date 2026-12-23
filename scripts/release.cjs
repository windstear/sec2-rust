const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),root=path.resolve(__dirname,'..'),{version}=require(path.join(root,'package.json'))
const binary=fs.readFileSync(path.join(root,'esp_prov.wasm')),mod=new WebAssembly.Module(binary)
if(WebAssembly.Module.imports(mod).length)throw Error('unexpected wasm imports')
const out=path.join(root,'dist',version),file='esp_prov.wasm'
const metadata={name:'sec2-rust',version,abi:1,security:2,patch:1,file,bytes:binary.length,sha256:crypto.createHash('sha256').update(binary).digest('hex')}
fs.mkdirSync(out,{recursive:true});fs.writeFileSync(path.join(out,file),binary);fs.writeFileSync(path.join(out,'manifest.json'),JSON.stringify(metadata,null,2)+'\n');console.log(metadata)
