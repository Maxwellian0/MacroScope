import json
import os
import unittest
from unittest.mock import patch
import server as s
from test_v5_staging import StagingTests


class ModerationTests(StagingTests):
    def setUp(self):
        super().setUp()
        self.key='test-only-owner-setup-key-1234567890'
        p=patch.dict(os.environ,{'MACROSCOPE_ADMIN_SETUP_KEY':self.key});p.start();self.addCleanup(p.stop)

    def signup(self,name):
        status,h,_=self.req('/api/action',{'action':'signup','name':name,'password':'test-password-123'})
        self.assertEqual(status,200);return h['Set-Cookie'].split(';')[0]

    def mod(self,cookie,action,**d):return self.req('/api/mod',{'action':action,**d},cookie=cookie)[0]
    def data(self,cookie,path='/api/state'):return json.loads(self.req(path,cookie=cookie)[2])
    def act(self,cookie,action,**d):return self.req('/api/action',{'action':action,**d},cookie=cookie)[0]

    def test_authorization_and_moderation(self):
        owner=self.signup('owner');member=self.signup('member');other=self.signup('other')
        self.assertEqual(self.req('/api/mod')[0],401)
        self.assertEqual(self.req('/admin')[0],401)
        self.assertEqual(self.req('/admin',cookie=member)[0],200)
        self.assertNotIn('users',self.data(member,'/api/mod'))
        self.assertEqual(self.mod(member,'claim',key='wrong'),403)
        status,h,_=self.req('/api/mod',{'action':'claim','key':self.key},cookie=owner);self.assertEqual(status,200);owner=h['Set-Cookie'].split(';')[0]
        self.assertEqual(self.mod(member,'claim',key=self.key),403)
        self.assertEqual(self.act(member,'post',title='GDP',body='Research',topic='Growth',region='Global'),200)
        pid=self.data(member)['posts'][0]['id']
        self.assertEqual(self.act(member,'comment',id=pid,body='Evidence'),200)
        cid=self.data(member)['posts'][0]['comments'][0]['id']
        self.assertEqual(self.act(member,'forecast',question='uk-cpi',probability=65,reasoning='Research'),200)
        self.assertEqual(self.mod(member,'hide_post',target=pid,reason='abuse'),403)
        self.assertEqual(self.mod(member,'report',kind='comment',target=cid,reason='Check evidence'),200)
        self.assertEqual(self.mod(member,'report',kind='comment',target=cid,reason='duplicate'),400)
        self.assertEqual(self.mod(member,'report',kind='user',target='other',reason='Check account'),200)
        self.assertEqual(self.mod(owner,'promote',target='other',reason='Trusted reviewer'),200)
        status,h,_=self.req('/api/action',{'action':'login','name':'other','password':'test-password-123'});self.assertEqual(status,200);other=h['Set-Cookie'].split(';')[0]
        self.assertEqual(self.mod(other,'suspend',target='member',reason='not allowed'),403)
        self.assertEqual(self.mod(other,'hide_comment',target=cid,reason='Review'),200)
        self.assertEqual(self.data(member)['posts'][0]['comments'],[])
        self.assertEqual(self.mod(owner,'restore_comment',target=cid,reason='Cleared'),200)
        self.assertEqual(self.mod(other,'lock',target=pid,reason='Review'),200)
        self.assertEqual(self.act(member,'comment',id=pid,body='Locked reply'),400)
        self.assertEqual(self.mod(other,'pin',target=pid,reason='Important'),200)
        self.assertEqual(self.data(member)['posts'][0]['pinned'],1)
        self.assertEqual(self.mod(other,'hide_post',target=pid,reason='Review'),200)
        self.assertEqual(self.data(member)['posts'],[])
        self.assertEqual(self.act(member,'vote',id=pid),400)
        self.assertEqual(self.mod(owner,'restore_post',target=pid,reason='Cleared'),200)
        self.assertEqual(self.mod(owner,'suspend',target='member',reason='Review'),200)
        self.assertIsNone(self.data(member)['user'])
        self.assertEqual(self.act(member,'post',title='Spam',body='Spam',topic='Growth',region='Global'),401)
        self.assertEqual(self.req('/api/action',{'action':'login','name':'member','password':'test-password-123'})[0],403)
        self.assertEqual(self.mod(owner,'reinstate',target='member',reason='Cleared'),200)
        self.assertEqual(self.mod(owner,'announce',body='Welcome to MacroScope',reason='Update'),200)
        self.assertEqual(self.data(owner)['announcement'],'Welcome to MacroScope')
        d=self.data(owner,'/api/mod');self.assertEqual(d['counts']['Accounts'],3);self.assertEqual(d['counts']['Forecasts'],1);self.assertEqual(d['counts']['Open reports'],2)
        self.assertEqual(self.mod(other,'resolve_report',target=d['reports'][0]['id'],reason='Reviewed'),200)
        self.assertEqual(self.data(owner,'/api/mod')['counts']['Open reports'],1)
        self.assertEqual(self.mod(owner,'suspend',target='owner',reason='No'),403)
        s.init();s.init();d=self.data(owner,'/api/mod');self.assertGreater(len(d['audit']),6)
        self.assertEqual(d['counts']['Discussions'],1);self.assertEqual(d['counts']['Replies'],1)
        self.assertEqual(self.data(owner)['forecasts'][0]['probability'],65)
        self.assertNotIn('hash',json.dumps(d['users']))

if __name__=='__main__':unittest.main()
