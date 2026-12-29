import { readFileSync } from 'node:fs';
import { openStore } from './store.mjs';
if(!process.env.BDSG_DEVELOPER_STATE || !process.env.BDSG_DEVELOPER_ORIGIN)throw new Error('Explicit state/origin required');
const store=openStore({stateDir:process.env.BDSG_DEVELOPER_STATE,publicOrigin:process.env.BDSG_DEVELOPER_ORIGIN,qa:false});
try{console.log(JSON.stringify(store.importDrafts(JSON.parse(readFileSync(new URL('./catalog-draft-import.json',import.meta.url),'utf8')))));}finally{store.close();}