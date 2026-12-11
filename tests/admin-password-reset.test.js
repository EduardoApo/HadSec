import {test} from 'node:test';
import assert from 'node:assert/strict';
import {pgcrypto} from '@electric-sql/pglite/contrib/pgcrypto';
import {acting,person,testDatabase} from './support/database.mjs';

test('PostgreSQL: only an administrator can reset another administrator password',async()=>{
 const db=await testDatabase({extensions:{pgcrypto}});
 try{
  await db.exec(`
   create schema extensions;
   create extension pgcrypto with schema extensions;
   alter table auth.users add recovery_token text, add recovery_sent_at timestamptz, add updated_at timestamptz;
   create table auth.refresh_tokens(user_id text);
   create table auth.sessions(user_id uuid);
  `);
  const actor='70000000-0000-4000-8000-000000000001';
  const target='70000000-0000-4000-8000-000000000002';
  const manager='70000000-0000-4000-8000-000000000003';
  for(const [id,role] of [[actor,'Administrador'],[target,'Administrador'],[manager,'Leitor']]){
   await person(db,id,'user'+id.at(-1),role);
  }
  await db.exec("update auth.users set recovery_token='old-token', recovery_sent_at=now()");
  await db.query("insert into user_permission_overrides(user_id,permission,granted,updated_by) values($1,'users.manage',true,$2)",[manager,actor]);
  await db.query('insert into auth.refresh_tokens values($1),($2)',[target,actor]);
  await db.query('insert into auth.sessions values($1),($2)',[target,actor]);

  const password='TemporaryPassword123';
  const reset=(id,value=password)=>db.query('select reset_admin_password($1,$2)',[id,value]);
  await acting(db,manager);
  await assert.rejects(reset(target),/Sem permissão/);
  await acting(db,actor);
  await assert.rejects(reset(actor),/Outro administrador/);
  await assert.rejects(reset(manager),/Administrador indisponível/);
  await assert.rejects(reset(target,'á'.repeat(37)),/72 bytes/);
  await reset(target);

  await db.exec('reset role');
  const {rows:[auth]}=await db.query('select extensions.crypt($2,encrypted_password)=encrypted_password as valid,recovery_token,recovery_sent_at from auth.users where id=$1',[target,password]);
  assert.deepEqual(auth,{valid:true,recovery_token:'',recovery_sent_at:null});
  assert.deepEqual((await db.query('select user_id from auth.sessions')).rows,[{user_id:actor}]);
  assert.deepEqual((await db.query('select user_id from auth.refresh_tokens')).rows,[{user_id:actor}]);
  assert.deepEqual((await db.query("select actor_id,entity_id,detail from audit_events where action='user.password_reset'")).rows,[{actor_id:actor,entity_id:target,detail:{}}]);
  await acting(db,target);
  assert.equal((await db.query('select is_platform_admin() as allowed')).rows[0].allowed,false);
  await db.exec('reset role');
  await db.query("update auth.users set encrypted_password='new-native-hash' where id=$1",[target]);
  await acting(db,target);
  assert.equal((await db.query('select is_platform_admin() as allowed')).rows[0].allowed,true);
 }finally{await db.close();}
});
