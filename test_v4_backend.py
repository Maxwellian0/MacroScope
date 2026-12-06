import sys,tempfile,json
from pathlib import Path
sys.path.insert(0,str(Path.cwd()));import server as s
from unittest.mock import patch
with tempfile.TemporaryDirectory() as d:
 s.DB=Path(d)/'test.db';s.init()
 with s.conn() as c:
  s.community_action(c,'alice',{'action':'sentiment','region':'United Kingdom','period':'12 months','value':1});s.community_action(c,'alice',{'action':'sentiment','region':'United Kingdom','period':'12 months','value':-1});s.community_action(c,'bob',{'action':'sentiment','region':'United Kingdom','period':'12 months','value':0});s.community_action(c,'alice',{'action':'profile','bio':'Researcher','interests':'GDP'})
 with s.conn() as c:
  data=s.community(c);assert data['sentiment']==[] and data['profiles']['alice']['bio']=='Researcher'
  for name in ('charlie','dan','eve'):s.community_action(c,name,{'action':'sentiment','region':'United Kingdom','period':'12 months','value':1})
  data=s.community(c);assert data['sentiment']==[{'region':'United Kingdom','period':'12 months','count':5,'counts':[1,1,3]}]
  try:s.community_action(c,'alice',{'action':'sentiment','region':'United Kingdom','period':'12 months','value':5});raise AssertionError('invalid accepted')
  except ValueError:pass
  print('SQLite sentiment update, aggregation, profile persistence, validation passed')
 def fake_request(url):
  from urllib.parse import urlparse,parse_qs
  q=parse_qs(urlparse(url).query)
  if 'comtradeapi' in url:
   partner=q['partnerCode'][0].split(',')[0];return json.dumps({'data':[{'primaryValue':1000000000,'period':2024,'flowCode':'X','cmdCode':'TOTAL','partnerCode':int(partner),'partnerDesc':'Test partner'}]}).encode()
  if 'worldbank' in url:return json.dumps([{},[{'date':'2024','value':123},{'date':'2023','value':None}]]).encode()
  if 'ons.gov.uk' in url:
   return json.dumps({'releases':[{'uri':'/releases/test','description':{'title':'Consumer price inflation test','release_date':'2099-01-01T09:00:00Z','finalised':False,'published':True}}]}).encode()
  raise ValueError('offline')
 with patch.object(s,'request',fake_request):
  s.CACHE.clear();t=s.trade('United States',2024,'X');assert t['rows'] and all(r['value']==1 for r in t['rows']);assert all(r['code']!='USA' for r in t['rows']);print('Trade mocked payload parsing passed')
  p=s.country_profile('United Kingdom');assert len(p['series'])==8 and p['series']['Population']=={'2024':123};print('Country profile mocked parsing passed')
  assert s.ons_releases(True)['items'][0]['provisional'];assert s.ons_releases(False)['items'][0]['topics']==['Inflation'];print('Calendar and ONS news mocked parsing passed')
 with patch.object(s,'request',side_effect=OSError('offline')):
  s.CACHE.clear()
  try:s.trade('United States',2023,'M');raise AssertionError('fabricated data')
  except OSError:pass
  print('Source failure test passed')
