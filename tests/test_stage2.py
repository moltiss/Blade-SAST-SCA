import json
import pytest
from sastsca.cli import main


def scan(tmp_path, capsys, source, suffix="py", *args):
    (tmp_path / f"sample.{suffix}").write_text(source, encoding="utf-8")
    code = main(["scan", "--path", str(tmp_path), "--config", str(tmp_path / "none.yml"), *args])
    report = json.loads(capsys.readouterr().out)
    return code, report


@pytest.mark.parametrize("source", [
    'cur.execute(f"SELECT * FROM users WHERE id={uid}")',
    'cur.execute("SELECT * FROM users WHERE id=" + uid)',
    'cur.execute("SELECT * FROM users WHERE id=%s" % uid)',
    'cur.execute("SELECT * FROM users WHERE id={}".format(uid))',
])
def test_dynamic_sql(tmp_path, capsys, source):
    code, report = scan(tmp_path, capsys, source)
    assert code == 1 and [f['rule'] for f in report['findings']] == ['SAST-003']


def test_parameterized_sql(tmp_path, capsys):
    code, report = scan(tmp_path, capsys, 'cur.execute("SELECT * FROM users WHERE id=?", (uid,))')
    assert code == 0 and not report['findings']


@pytest.mark.parametrize("source", [
    'import pickle as p\np.loads(data)',
    'from pickle import loads as decode\ndecode(data)',
    'import yaml\nyaml.load(data, Loader=yaml.UnsafeLoader)',
    'import yaml\nyaml.load(data)',
])
def test_unsafe_deserialization(tmp_path, capsys, source):
    code, report = scan(tmp_path, capsys, source)
    assert code == 1 and [f['rule'] for f in report['findings']] == ['SAST-004']


def test_safe_yaml_json(tmp_path, capsys):
    code, report = scan(tmp_path, capsys, 'import yaml, json\nfrom yaml import SafeLoader as SL\nyaml.safe_load(data)\nyaml.load(data, Loader=SL)\njson.loads(data)')
    assert code == 0 and not report['findings']


@pytest.mark.parametrize("source", [
    'import hashlib\nhashlib.md5(data)',
    'from hashlib import sha1 as old\nold(data)',
    'import hashlib as h\nh.new("SHA1", data)',
])
def test_weak_hash(tmp_path, capsys, source):
    code, report = scan(tmp_path, capsys, source)
    assert code == 0 and [f['rule'] for f in report['findings']] == ['SAST-005']
    assert report['findings'][0]['severity'] == 'Medium'


def test_safe_hash_and_text(tmp_path, capsys):
    code, report = scan(tmp_path, capsys, 'import hashlib\nhashlib.sha256(data)\n# pickle.loads(data)\ns = "hashlib.md5(data)"')
    assert code == 0 and not report['findings']


def test_js_new_rules(tmp_path, capsys):
    code, report = scan(tmp_path, capsys, 'db.query(`SELECT * FROM users WHERE id=${uid}`);\nserialize.unserialize(data);\ncrypto.createHash("md5");', 'js')
    assert code == 1 and [f['rule'] for f in report['findings']] == ['SAST-003','SAST-004','SAST-005']


def test_suppression_and_medium_threshold(tmp_path, capsys):
    code, report = scan(tmp_path, capsys, 'import hashlib, pickle\npickle.loads(data) # sast-ignore SAST-004\nhashlib.md5(data)', 'py', '--fail-on', 'medium')
    assert code == 1 and [f['rule'] for f in report['findings']] == ['SAST-005']
