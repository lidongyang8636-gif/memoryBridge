import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';

export function createLeaseManager({path: leasePath,now=()=>Date.now()}) {
  async function transaction(fn) {
    await mkdir(path.dirname(leasePath),{recursive:true});
    const db=new DatabaseSync(leasePath,{timeout:5000});
    try {
      db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS generation(id INTEGER PRIMARY KEY CHECK(id=1), value INTEGER NOT NULL); INSERT OR IGNORE INTO generation VALUES(1,0); CREATE TABLE IF NOT EXISTS leases(repo_id TEXT,scope TEXT,owner TEXT,fencing_token INTEGER,acquired_at INTEGER,expires_at INTEGER,PRIMARY KEY(repo_id,scope)); BEGIN IMMEDIATE;');
      try{const result=fn(db);db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}
    }finally{db.close();}
  }
  const ttl = n=>{if(!Number.isSafeInteger(n)||n<=0)throw Error('invalid lease ttl');return n;};
  function valid(db,{repoId,scope,fencingToken,owner}){
    const row=db.prepare('SELECT * FROM leases WHERE repo_id=? AND scope=?').get(repoId,scope);
    if(!row||row.fencing_token!==fencingToken||owner&&row.owner!==owner)throw Error('lease fenced by newer owner');
    if(row.expires_at<=now())throw Error('lease expired');return row;
  }
  return {
    acquire:async({repoId,scope,owner,ttlMs=30000})=>transaction(db=>{
      if(!repoId||!scope||!owner)throw Error('lease identity required');ttl(ttlMs);
      const current=db.prepare('SELECT * FROM leases WHERE repo_id=? AND scope=?').get(repoId,scope);
      if(current&&current.expires_at>now())throw Error('repo/scope already leased');
      const n=db.prepare('UPDATE generation SET value=value+1 WHERE id=1 RETURNING value').get().value;
      const row={repo_id:repoId,scope,owner,fencing_token:n,acquired_at:now(),expires_at:now()+ttlMs};
      db.prepare('INSERT OR REPLACE INTO leases VALUES(?,?,?,?,?,?)').run(repoId,scope,owner,n,row.acquired_at,row.expires_at);
      return row;
    }),
    validate:async args=>transaction(db=>valid(db,args)),
    renew:async(args)=>transaction(db=>{const row=valid(db,args);row.expires_at=now()+ttl(args.ttlMs??30000);db.prepare('UPDATE leases SET expires_at=? WHERE repo_id=? AND scope=?').run(row.expires_at,args.repoId,args.scope);return row;}),
    release:async(args)=>transaction(db=>{const row=db.prepare('SELECT * FROM leases WHERE repo_id=? AND scope=?').get(args.repoId,args.scope);if(!row)return;if(row.fencing_token!==args.fencingToken)throw Error('lease fenced');db.prepare('DELETE FROM leases WHERE repo_id=? AND scope=?').run(args.repoId,args.scope);}),
    inspect:async(repoId,scope)=>transaction(db=>{const row=db.prepare('SELECT * FROM leases WHERE repo_id=? AND scope=?').get(repoId,scope);return row&&row.expires_at>now()?row:null;}),
  };
}
