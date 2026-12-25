"""Generic public NLP runtime test (no voice/personality/model weights beyond
the exact public spaCy English model). Only called in the confined child.
"""
import hashlib,json,os,stat,sys
from pathlib import Path,PurePosixPath
MAX_FILES=5000;MAX_BYTES=512*1024**2
TEXTS=(
'Hello world.','The quick brown fox jumps over the lazy dog.',
'I will record a new record.','The network address is ten dot zero dot zero dot one.',
'A qubit and a hexadecimal number.','Unfamiliar words: zentharix, blenfrost, quorvex.',
'The engineer will inspect the object before the test.','The router reads the destination address.',
'The address is one hundred ninety two dot one hundred sixty eight dot one dot one.',
'A reliable checksum detects changes to a file.','A minute amount of salt takes one minute to dissolve.',
'The present is a present for you.','Please close the application before removing the drive.',
'Seven plus five equals twelve.','The software program checks the certificate.',
'Read these instructions carefully before proceeding.','We can move one file to another folder.',
'The odd words are quendor, trelvox, and flenswick.',
'The spring wind makes the leaves move.','The small bird flew over the garden.')
def verify_tree(stage,raw,expected):
    if len(raw)>2*1024**2 or hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Exact independent public stage manifest differs')
    manifest=json.loads(raw);files=manifest['files']
    if set(manifest)!={'files','lane','omitted'} or not 1<=len(files)<=MAX_FILES:raise ValueError('Public manifest shape')
    expected_dirs={'.'}
    for n,row in files.items():
        p=PurePosixPath(n)
        if p.is_absolute() or p.as_posix()!=n or '..' in p.parts or '\\' in n or not isinstance(row,list) or len(row)!=2 or type(row[0]) is not int or row[0]<0:raise ValueError('Unexpected public stage path')
        expected_dirs.update(x.as_posix() for x in p.parents)
    seen=set();dirs={'.'};total=0
    for path in stage.rglob('*'):
        rel=path.relative_to(stage).as_posix();s=path.lstat()
        if path.is_symlink() or getattr(s,'st_file_attributes',0)&0x400:raise ValueError('Public stage reparse refused')
        if stat.S_ISDIR(s.st_mode):dirs.add(rel);continue
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or rel not in files or rel in seen:raise ValueError('Unexpected public file')
        seen.add(rel);total+=s.st_size
        if len(seen)>MAX_FILES or total>MAX_BYTES or s.st_size!=files[rel][0]:raise ValueError('Public stage extent')
        with path.open('rb') as f:
            opened=os.fstat(f.fileno())
            if (opened.st_ino,opened.st_dev,opened.st_size)!=(s.st_ino,s.st_dev,s.st_size):raise ValueError('Opened different public file')
            digest=hashlib.file_digest(f,'sha256').hexdigest()
        if digest!=files[rel][1]:raise ValueError('Public stage content differs')
    if seen!=set(files) or dirs!=expected_dirs:raise ValueError('Public stage member set differs')
    return manifest
def tagging():
    import spacy
    from pydantic import BaseModel,ValidationError,ConfigDict
    from num2words import num2words
    spacy.require_cpu()
    class Fixture(BaseModel):
        model_config=ConfigDict(strict=True)
        number:int
    if Fixture(number=42).number!=42 or num2words(42)!='forty-two':raise ValueError('Public fixture mismatch')
    try:Fixture(number='42')
    except ValidationError:pass
    else:raise ValueError('Public strict validation absent')
    return spacy
def evaluate(model):
    rows=[]
    for t in TEXTS:
        d=model(t);rows.append([[x.text,x.tag_,x.pos_,x.whitespace_] for x in d])
    return rows
def main(stage,manifest_raw,manifest_sha,lane,identity_check,witness=lambda _:None):
    if sys.platform!='win32' or sys.version_info[:3]!=(3,14,11) or not sys.flags.isolated or not sys.flags.no_site:
        raise PermissionError('Exact isolated authenticated public CP314 child required')
    manifest=verify_tree(stage,manifest_raw,manifest_sha)
    witness('PUBLIC_NLP_EXACT_TREE_CONFIRMED')
    if manifest['lane']!=lane:raise ValueError('Lane mismatch')
    identity_check()
    witness('PUBLIC_NLP_RUNTIME_CONFIRMED_BEFORE_IMPORT')
    # Do not execute .pth or install anything. The protected stage is the
    # only explicitly appended package source.
    sys.path.append(str(stage));sys.dont_write_bytecode=True
    import importlib.metadata as metadata
    inventory={d.metadata['Name'].lower().replace('_','-'):d.version for d in metadata.distributions(path=[str(stage)])}
    if len(inventory)!=48 or inventory.get('pydantic-core')!='2.50.5' or inventory.get('spacy')!='3.8.18' or inventory.get('en-core-web-sm')!='3.8.0':
        raise ValueError('Unexpected exact public distribution inventory')
    witness('PUBLIC_NLP_PACKAGE_METADATA_CONFIRMED')
    spacy=tagging()
    witness('PUBLIC_NLP_IMPORTS_CONFIRMED')
    model=spacy.load(stage/'en_core_web_sm/en_core_web_sm-3.8.0',enable=['tok2vec','tagger'])
    identity_check()
    witness('PUBLIC_NLP_TAGGER_LOADED')
    first=evaluate(model);second=evaluate(model)
    if first!=second:raise ValueError('Public POS repeatability mismatch')
    identity_check()
    if verify_tree(stage,manifest_raw,manifest_sha)!=manifest:raise ValueError('Public source tree changed')
    if any(k in sys.modules for k in ('torch','transformers','misaki','phonemizer')):raise ValueError('Removed optional package imported')
    return {'tags':first,'packages':len(inventory),'pydantic_strict':True,'repeatable':True}
