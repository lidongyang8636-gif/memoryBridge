import { execFileSync } from 'node:child_process';
import { mkdir, readFile, realpath, readdir, writeFile, rm, lstat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hasWeakSourceRefs, parseUnit, serializeUnit, KIND_DIRECTORY, validateUnit } from './unit.mjs';
import { fullCommit, relativePath, matchesManifest, verifySourceRef } from './proof.mjs';
import { atomic, canonical, digest, exclusive, exists } from './io.mjs';

function gitBuffer(repo, args, { input, index } = {}) {
  const env = { ...process.env };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR']) delete env[key];
  if (index) env.GIT_INDEX_FILE = index;
  return execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'core.hooksPath=NUL', ...args], {
    cwd: repo, env, input, maxBuffer: 32 * 1024 * 1024, windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}
function git(repo, args, options = {}) {
  return gitBuffer(repo, args, options).toString('utf8').trimEnd();
}
const head = repo => { try { return git(repo, ['rev-parse','--verify','HEAD']).trim(); } catch { return null; } };
function show(repo, revision, file) { return gitBuffer(repo, ['show', `${revision}:${file}`]).toString('utf8'); }
const rows = text => text.split(/\r?\n/).filter(Boolean).map(JSON.parse);
const opFile = (repo, id) => path.join(repo,'.memory','operations',`${digest(id).slice(7)}.json`);
const message = (repo, commit) => git(repo, ['show', '-s', '--format=%B', commit]);
function changedFiles(repo, parent, commit, prefix) {
  const args = parent
    ? ['diff-tree', '--no-commit-id', '--name-only', '-r', '--diff-filter=AM', parent, commit]
    : ['ls-tree', '-r', '--name-only', commit];
  if (prefix) args.push('--', prefix);
  return git(repo, args).split(/\r?\n/).filter(Boolean).sort();
}
function field(text, name) {
  return new RegExp(`^${name}: (.+)$`, 'm').exec(text)?.[1] ?? null;
}

export async function assertIsolatedRepo(repoPath, { allowedRoots = [] } = {}) {
  if (!Array.isArray(allowedRoots) || allowedRoots.some(r => typeof r !== 'string' || r.trim().length === 0)) {
    throw new TypeError('allowedRoots must be an array of non-empty strings');
  }
  const repo = await realpath(repoPath);
  const stageRoots = [new URL('./runtime/p1/', import.meta.url), new URL('../memory-maintenance/runtime/p3b/', import.meta.url)]
    .map(u => path.resolve(fileURLToPath(u)));
  const extraRoots = await Promise.all(allowedRoots.map(r => realpath(r)));
  const allRoots = [...stageRoots, ...extraRoots];
  if (!allRoots.some(root => { const r=path.relative(root,repo); return r && !r.startsWith('..') && !path.isAbsolute(r); })) {
    throw new Error('canonical writes are restricted to isolated runtime/p1 or runtime/p3b repositories');
  }
  if (!(await lstat(path.join(repo,'.git'))).isDirectory()) throw new Error('independent .git directory required');
  if (path.resolve(git(repo,['rev-parse','--show-toplevel']).trim()).toLowerCase() !== repo.toLowerCase()) throw new Error('repo root mismatch');
  return repo;
}

async function safeWritePath(repo, file) {
  relativePath(file);
  let dir=path.dirname(path.join(repo,file));
  while (!await exists(dir)) dir=path.dirname(dir);
  const resolved=await realpath(dir), rel=path.relative(repo,resolved);
  if (rel.startsWith('..')||path.isAbsolute(rel)) throw new Error('write path escapes repo');
  if (await exists(path.join(repo,file)) && (await lstat(path.join(repo,file))).isSymbolicLink()) throw new Error('symlink target forbidden');
}

async function assertTargetUnitAvailable(repo, base, unit, file) {
  const tracked = base
    ? git(repo, ['ls-tree', '-r', '--name-only', base, '--', 'memories'])
      .split(/\r?\n/).filter(Boolean)
    : [];
  const basename = `${unit.memory_id}.md`;
  if (tracked.some(item => path.posix.basename(item) === basename)) {
    throw new Error(`memory_id already exists: ${unit.memory_id}`);
  }
  if (await exists(path.join(repo, file))) throw new Error(`target Unit is dirty: ${file}`);
  const staged = git(repo, ['diff', '--cached', '--name-only', '--', file]);
  if (staged) throw new Error(`target Unit is staged: ${file}`);
  const untracked = git(repo, ['ls-files', '--others', '--exclude-standard', '--', 'memories'])
    .split(/\r?\n/).filter(Boolean);
  if (untracked.some(item => path.posix.basename(item) === basename)) {
    throw new Error(`target Unit is dirty: ${file}`);
  }
}

export async function verifyUnitRefs({repoPath,revision,manifestFiles,units,sourceStore}) {
  if (!fullCommit(revision)) throw new Error('explicit C1 required');
  let verifiedRefs=0;
  for (const unit of units) for (const ref of unit.source_refs) {
    const commit=ref.repo_commit ?? revision;
    const candidates=ref.manifest_path ? [relativePath(ref.manifest_path,'source-manifest')] : manifestFiles;
    let match;
    for (const file of candidates) {
      try { if(rows(show(repoPath,commit,file)).some(row=>matchesManifest(row,ref))) {match=file;break;} } catch {}
    }
    if (!match) throw new Error(`source_ref ${ref.asset_id} not found in exact manifest C1`);
    ref.manifest_path=match;ref.repo_commit=commit;
    if (!sourceStore) throw new Error('sourceStore required for CAS and sealed locator verification');
    const proof=await verifySourceRef({repoPath,sourceStore,ref});
    if(proof.status!=='verified')throw new Error(`source proof ${proof.status}: ${proof.reason}`);
    ref.capture_id=proof.capture_id; ref.segment_hash=proof.segment_hash;
    verifiedRefs++;
  }
  if(!verifiedRefs)throw new Error('no verified source references');
  return verifiedRefs;
}

async function stageCommit(repo, files, parent, message, index) {
  await rm(index,{force:true});
  git(repo,parent?['read-tree',parent]:['read-tree','--empty'],{index});
  for(const [file,content] of Object.entries(files)) {
    const blob=git(repo,['hash-object','-w','--stdin'],{input:content});
    git(repo,['update-index','--add','--cacheinfo',`100644,${blob},${file}`],{index});
  }
  const tree=git(repo,['write-tree'],{index});
  if(parent && tree===git(repo,['rev-parse',`${parent}^{tree}`]))throw new Error('no content changes; explicit source commit required');
  return git(repo,['commit-tree',tree,...(parent?['-p',parent]:[]),'-m',message]);
}

async function publish(repo, commit, parent, expectedFiles, guard, stage) {
  const current=head(repo);
  await guard(stage,{repoPath:repo,parent,commit,current});
  if(current!==commit) {
    if(current!==parent)throw new Error(`base-drift:${stage}`);
    git(repo,['update-ref','HEAD',commit,parent??'0'.repeat(40)]);
  }
  await guard(`${stage}-published`,{repoPath:repo,parent,commit,current:head(repo)});
  for(const [file,content]of Object.entries(expectedFiles)) {
    await safeWritePath(repo,file);await atomic(path.join(repo,file),content);
  }
}

export async function commitMemoryUnits(options) {
  const {sourceStore,manifestFiles=[],units,guard=async()=>{},fault=async()=>{}}=options;
  if(!sourceStore || !Array.isArray(units)||!units.length)throw new Error('sourceStore and non-empty units required');
  if (units.some(hasWeakSourceRefs)) throw new Error('weak source refs cannot enter canonical commit');
  const repo=await assertIsolatedRepo(options.repoPath, { allowedRoots: options.allowedRoots ?? [] });
  units.forEach(validateUnit);
  const paths=units.map(u=>`memories/${KIND_DIRECTORY[u.kind]}/${u.memory_id}.md`);
  if(new Set(paths).size!==paths.length)throw new Error('duplicate memory_id');
  const normalized=structuredClone(units);
  const manifestPaths=[...new Set(manifestFiles)].sort().map(p=>relativePath(p,'source-manifest'));
  if(options.sourceCommit && options.baseCommit && options.baseCommit!==options.sourceCommit) {
    throw new Error('sourceCommit must equal baseCommit');
  }
  for(const file of [...manifestPaths,...paths])await safeWritePath(repo,file);
  const operationId=options.operationId??digest(canonical({manifestPaths,units:normalized}));
  const intent=digest(canonical({units:normalized,manifestPaths,base:options.baseCommit??null,sourceCommit:options.sourceCommit??null}));
  return exclusive(path.join(repo,'.memory'),async()=>{
    const recordFile=opFile(repo,operationId);
    let tx;
    if(await exists(recordFile)) {
      tx=JSON.parse(await readFile(recordFile,'utf8'));
      if(tx.intent!==intent)throw new Error('operation intent binding mismatch');
    } else {
      const base=options.baseCommit??head(repo);
      if(options.sourceCommit && base!==options.sourceCommit) {
        throw new Error('sourceCommit must equal baseCommit');
      }
      if(base!==head(repo))throw new Error('base-drift:before-operation');
      const manifests={};
      for(const file of manifestPaths) {
        const content=await readFile(path.join(repo,file),'utf8');
        if(!content.endsWith('\n'))throw new Error('manifest must end with LF');
        rows(content);
        let prior='';try{if(base)prior=show(repo,base,file);}catch{}
        if(prior&&!content.startsWith(prior))throw new Error('manifest append-only prefix changed');
        manifests[file]=content;
      }
      if(!manifestPaths.length&&!fullCommit(options.sourceCommit))throw new Error('explicit sourceCommit or manifest changes required');
      for(const [index,file] of paths.entries()) {
        await assertTargetUnitAvailable(repo,base,normalized[index],file);
      }
      tx={schemaVersion:2,operationId,intent,base,c1:options.sourceCommit??null,c2:null,manifests,units:normalized,paths,sourceStore:path.resolve(sourceStore),verifiedRefs:0};
      await atomic(recordFile,JSON.stringify(tx)+'\n');
    }
    const save=()=>atomic(recordFile,JSON.stringify(tx)+'\n');
    const index=path.join(repo,'.memory',`index-${digest(operationId).slice(7)}`);
    if(!tx.c1) {
      if(head(repo)!==tx.base)throw new Error('base-drift:before-c1');
      await guard('before-c1',{parent:tx.base,current:head(repo)});
      tx.c1=await stageCommit(repo,tx.manifests,tx.base,`memory C1\n\nOperation: ${operationId}\nIntent: ${intent}`,index);
      await save();await fault('c1-prepared');
    }
    if(!options.sourceCommit) {
      if(!tx.c2||head(repo)!==tx.c2)await publish(repo,tx.c1,tx.base,tx.manifests,guard,'c1');
    }
    await fault('after-c1');
    const resolved=structuredClone(tx.units);
    tx.verifiedRefs=await verifyUnitRefs({repoPath:repo,revision:tx.c1,manifestFiles:manifestPaths,units:resolved,sourceStore});
    const files=Object.fromEntries(resolved.map((u,i)=>[tx.paths[i],serializeUnit(u)]));
    if(!tx.c2) {
      const parent=tx.c1;
      if(head(repo)!==parent)throw new Error('base-drift:before-c2');
      await guard('before-c2',{parent,current:head(repo),c1:tx.c1});
      tx.c2=await stageCommit(repo,files,parent,`memory C2\n\nOperation: ${operationId}\nIntent: ${intent}\nManifest: ${tx.c1}`,index);
      tx.files=files;await save();await fault('c2-prepared');
    }
    const verified=await verifyCommittedOperation({repoPath:repo,operationId,c1:tx.c1,c2:tx.c2,sourceStore});
    if(!verified.ok)throw new Error(`committed operation mismatch: ${verified.reason}`);
    await publish(repo,tx.c2,tx.c1,tx.files,guard,'c2');
    await fault('after-c2');
    tx.completed=true;await save();await rm(index,{force:true});
    return {c1:tx.c1,c2:tx.c2,verifiedRefs:tx.verifiedRefs,unitFiles:tx.paths,manifestFiles:manifestPaths,operationId};
  });
}

export async function verifyCommittedOperation({repoPath,operationId,c1,c2,sourceStore}) {
  try {
    if(!operationId||!fullCommit(c1)||!fullCommit(c2))throw new Error('operation identity and exact commits required');
    const text=message(repoPath,c2);
    if(field(text,'Operation')!==operationId)throw new Error('C2 operation mismatch');
    if(field(text,'Manifest')!==c1)throw new Error('C2 manifest pointer mismatch');
    const intent=field(text,'Intent');
    if(!intent)throw new Error('C2 intent missing');
    const parent=git(repoPath,['rev-parse',`${c2}^`]);
    if(parent!==c1)throw new Error('C2 parent mismatch');
    let base=null;
    try{base=git(repoPath,['rev-parse',`${c1}^`]);}catch{}
    const manifestFiles=changedFiles(repoPath,base,c1,'source-manifest');
    if(!manifestFiles.length)throw new Error('C1 has no manifest changes');
    const allC2Changes=changedFiles(repoPath,c1,c2);
    if(!allC2Changes.length)throw new Error('C2 has no Unit changes');
    if(allC2Changes.some(file=>!file.startsWith('memories/')||!file.endsWith('.md'))) {
      throw new Error('C2 contains non-Unit paths');
    }
    for(const file of manifestFiles) {
      const content=show(repoPath,c1,file);
      if(!content.endsWith('\n'))throw new Error('C1 manifest must end with LF');
      rows(content);
    }
    const canonicalUnits=[];
    for(const file of allC2Changes) {
      const actual=show(repoPath,c2,file);
      canonicalUnits.push(parseUnit(actual));
    }
    const ids=new Set();
    for(const unit of canonicalUnits){
      if(ids.has(unit.memory_id))throw new Error('duplicate memory_id in C2');
      ids.add(unit.memory_id);
      for(const ref of unit.source_refs??[]){
        if(ref.repo_commit!==c1)throw new Error('Unit source_ref does not point to C1');
        if(!manifestFiles.includes(ref.manifest_path))throw new Error('Unit source_ref manifest is absent from C1');
      }
    }
    if(!sourceStore)throw new Error('sourceStore required for committed proof');
    await verifyUnitRefs({repoPath,revision:c1,manifestFiles,units:canonicalUnits,sourceStore});
    return {ok:true,c1,c2,operationId,base,units:canonicalUnits,manifestFiles};
  }catch(error){return {ok:false,reason:error.message};}
}

export async function prepareRecoveryRecord({repoPath,requestId,c1,c2=null}) {
  const file=opFile(repoPath,requestId);
  if(!await exists(file))throw new Error('no persisted operation intent');
  const tx=JSON.parse(await readFile(file,'utf8'));
  if(tx.c1!==c1||tx.c2!==c2)throw new Error('recovery commit binding mismatch');
  return tx;
}
