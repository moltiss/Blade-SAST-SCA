import json
import time
import pytest
from sastsca.cli import main
from sastsca import sca
from sastsca.parsers.dependencies import resolve


def cli(tmp_path, capsys, *args):
    code=main(['scan','--path',str(tmp_path),'--config',str(tmp_path/'none.yml'),'--cache-dir',str(tmp_path/'.osv-cache'),*args])
    return code,json.loads(capsys.readouterr().out)


def advisory():
    return {'id':'TEST-ADVISORY-001','aliases':['CVE-TEST-0001'],'summary':'Synthetic unit-test advisory',
            'severity':[{'type':'CVSS_V3','score':'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}],
            'affected':[{'package':{'name':'demo-lib','ecosystem':'PyPI'},'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'2.0'}]}]},
                        {'package':{'name':'other','ecosystem':'PyPI'},'ranges':[{'type':'ECOSYSTEM','events':[{'fixed':'1.1'}]}]}]}


def test_requirements(tmp_path):
    p=tmp_path/'requirements.txt';p.write_text('Demo_Lib==1.0 # example\n# skip\nfoo>=2\n')
    deps,errors=resolve(tmp_path,[p]);assert deps[0]['package']=='demo-lib' and deps[0]['version']=='1.0' and len(errors)==1


def test_npm_lock(tmp_path):
    p=tmp_path/'package.json'; p.write_text(json.dumps({'dependencies':{'demo':'^1.0.0'}}))
    q=tmp_path/'package-lock.json';q.write_text(json.dumps({'packages':{'':{'dependencies':{'demo':'^1.0.0'}},'node_modules/demo':{'version':'1.2.0'}}}))
    deps,errors=resolve(tmp_path,[p,q]);assert not errors and deps[0]['version']=='1.2.0'


def test_npm_unresolved(tmp_path):
    p=tmp_path/'package.json';p.write_text('{"dependencies":{"demo":"^1.0.0"}}')
    deps,errors=resolve(tmp_path,[p]);assert not deps and errors


def test_installed_metadata(tmp_path):
    p=tmp_path/'requirements.txt'; p.write_text('demo-lib>=1\n')
    site=tmp_path/'site';dist=site/'demo_lib-1.2.dist-info';dist.mkdir(parents=True)
    (dist/'METADATA').write_text('Metadata-Version: 2.1\nName: demo-lib\nVersion: 1.2\n')
    deps,errors=resolve(tmp_path,[p],site);assert not errors and deps[0]['version']=='1.2'


def test_osv_and_cache(tmp_path,capsys,monkeypatch):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0\n')
    calls=[]
    def fake(payload):
        calls.append(payload);return {'vulns':[advisory()]}
    monkeypatch.setattr(sca,'_post',fake)
    code,r=cli(tmp_path,capsys); f=r['findings'][0]
    assert code==1 and f['severity']=='Critical' and f['recommended_version']=='2.0' and f['cvss_v3']==9.8
    code,r=cli(tmp_path,capsys,'--offline');assert code==1 and r['sca']['sources']['cache']==1 and len(calls)==1


def test_no_vulnerability(tmp_path,capsys,monkeypatch):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0')
    monkeypatch.setattr(sca,'_post',lambda p:{})
    code,r=cli(tmp_path,capsys);assert code==0 and r['sca']['status']=='complete' and not r['findings']


def test_unavailable_osv(tmp_path,capsys,monkeypatch):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0')
    def fail(p): raise OSError('offline')
    monkeypatch.setattr(sca,'_post',fail)
    code,r=cli(tmp_path,capsys);assert code==2 and r['sca']['status']=='incomplete'


def test_offline_cache_miss(tmp_path,capsys):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0')
    code,r=cli(tmp_path,capsys,'--offline');assert code==2 and r['sca']['checked']==0


def test_expired_cache(tmp_path,capsys,monkeypatch):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0')
    monkeypatch.setattr(sca,'_post',lambda p:{})
    assert cli(tmp_path,capsys)[0]==0
    entry=next((tmp_path/'.osv-cache').glob('*.json'));d=json.loads(entry.read_text());d['fetched_at']=time.time()-sca.TTL-1;entry.write_text(json.dumps(d))
    assert cli(tmp_path,capsys,'--offline')[0]==2


def test_pagination(tmp_path,capsys,monkeypatch):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0')
    monkeypatch.setattr(sca,'_post',lambda p:{'vulns':[advisory()]} if 'page_token' in p else {'next_page_token':'next'})
    code,r=cli(tmp_path,capsys);assert code==1 and len(r['findings'])==1


def test_unknown_severity(tmp_path,capsys,monkeypatch):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0')
    a=advisory();a.pop('severity');monkeypatch.setattr(sca,'_post',lambda p:{'vulns':[a]})
    code,r=cli(tmp_path,capsys);assert code==1 and 'unknown' in r['findings'][0]['severity_source']


def test_sast_only(tmp_path,capsys):
    (tmp_path/'requirements.txt').write_text('demo-lib>=1')
    code,r=cli(tmp_path,capsys,'--sast-only');assert code==0 and r['sca']['status']=='skipped'


def test_md_combined(tmp_path,capsys,monkeypatch):
    (tmp_path/'requirements.txt').write_text('demo-lib==1.0');(tmp_path/'x.py').write_text('eval(value)')
    monkeypatch.setattr(sca,'_post',lambda p:{'vulns':[advisory()]})
    code=main(['scan','--path',str(tmp_path),'--config',str(tmp_path/'none.yml'),'--cache-dir',str(tmp_path/'.osv-cache'),'--format','md'])
    text=capsys.readouterr().out;assert code==1 and 'SAST-002' in text and 'TEST-ADVISORY-001' in text and 'stage 3' in text
