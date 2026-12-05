import {open,readFile,rename,unlink,mkdir} from 'node:fs/promises';
import {dirname,isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
/** Use only from Electron main process after app.whenReady(). One writer per file. */
export class ElectronSecureStore{
  constructor(safeStorage,path){if(!isAbsolute(path))throw Error('absolute private path required');this.safe=safeStorage;this.path=path;}
  #available(){if(!this.safe.isEncryptionAvailable()||this.safe.getSelectedStorageBackend?.()==='basic_text')throw Error('OS secure storage unavailable');}
  async load(){this.#available();let b;try{b=await readFile(this.path);}catch(e){if(e.code==='ENOENT')return null;throw e;}if(!b.length||b.length>262144)throw Error('invalid encrypted record');return JSON.parse(this.safe.decryptString(b));}
  async save(value){
    this.#available();const text=JSON.stringify(value);if(Buffer.byteLength(text)>131072)throw Error('record too large');
    const dir=dirname(this.path);await mkdir(dir,{recursive:true,mode:0o700});
    const tmp=`${this.path}.${randomUUID()}.tmp`;let owned=false;let f;
    try{f=await open(tmp,'wx',0o600);owned=true;await f.writeFile(this.safe.encryptString(text));await f.sync();await f.close();f=null;await rename(tmp,this.path);owned=false;
      if(process.platform!=='win32'){const d=await open(dir,'r');try{await d.sync();}finally{await d.close();}}
    }finally{if(f)await f.close().catch(()=>{});if(owned)await unlink(tmp).catch(()=>{});}
  }
}
