"""Execute pytest in a disposable copy. Arbitrary code requires a container."""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path,PurePosixPath
from xml.etree import ElementTree as ET
from backend.config import ASSETS,ROOT
from backend.orchestrator.hashing import copy_tree,digest,files
from backend.integrations.tooling import availability
from backend.satra.trusted_data import RESERVED as RESERVED_TRUSTED


def _lf_digest(data: bytes) -> str:
    """Hash pinned Python source using the manifest's LF-normalized contract."""
    return hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest()


def permitted_builtin(root):
    index=ASSETS/'scenarios/laboratory_hashes.json'
    allowed=json.loads(index.read_text()).get('python_sources',[]) if index.exists() else []
    names=files(root)
    if any(f.endswith(('.so','.pyd','.dll','.dylib','.pyw','.pth','.zip','.egg')) for f in names):return False
    for name in ('pytest.ini','fixtures/invoice.pdf'):
        reference=ASSETS/'demo_project/InvoiceHub'/name;candidate=Path(root)/name
        if not candidate.is_file() or digest(candidate.read_bytes())!=digest(reference.read_bytes()):return False
    return all(_lf_digest((Path(root)/f).read_bytes()) in allowed for f in names if f.endswith('.py'))


def container_user_args(engine):
    # Preserve host ownership for bind-mounted Docker workspaces without changing sandbox controls.
    if engine == 'docker' and os.name == 'posix':
        return ['--user', f'{os.getuid()}:{os.getgid()}']
    return []

# [owner review: SATRA] Trusted gate runs (docs/satra/harness-isolation.md): the base tests and ini are mounted read-only at
# /trusted, the head at /work, and pytest starts from /trusted with every head config source switched off.
TRUSTED_PLUGIN='asent_satra_trusted_run'
TRUSTED_PYTHON=['python','-P','-s','-m','pytest']

# [owner review: SATRA] SATRA-specific seccomp profile with runc, pytest, and asyncio syscalls; shared profile preserved for CAVR
SECCOMP_PROFILE = (ASSETS / "docker" / "satra-seccomp.json").resolve()
SHARED_SECCOMP_PROFILE = (ASSETS / "docker" / "asent-seccomp.json").resolve()


def validate_seccomp_profile(profile_path):
    """Validate that the seccomp profile exists, is readable, and is a valid JSON object with required fields.

    Returns (Path, None) on success; (None, error_str) on failure.
    """
    if profile_path is None:
        return None, None
    try:
        path = Path(profile_path).resolve()
    except Exception as exc:
        return None, f"invalid profile path: {exc}"
    if not path.is_file():
        return None, f"seccomp profile not found at {path}"
    if not os.access(path, os.R_OK):
        return None, f"seccomp profile not readable at {path}"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None, f"seccomp profile must be a JSON object: {path}"
        if "defaultAction" not in data or "syscalls" not in data:
            return None, f"seccomp profile missing defaultAction or syscalls: {path}"
        actions = {"SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO", "SCMP_ACT_TRAP", "SCMP_ACT_KILL",
                   "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD", "SCMP_ACT_LOG",
                   "SCMP_ACT_TRACE", "SCMP_ACT_NOTIFY"}
        if data["defaultAction"] not in actions or not isinstance(data["syscalls"], list):
            return None, f"seccomp profile has an invalid defaultAction or syscalls list: {path}"
        for entry in data["syscalls"]:
            if (not isinstance(entry, dict) or entry.get("action") not in actions or
                    not isinstance(entry.get("names"), list) or
                    any(not isinstance(name, str) or not name for name in entry["names"])):
                return None, f"seccomp profile has an invalid syscall rule: {path}"
    except Exception as exc:
        return None, f"invalid seccomp profile JSON at {path}: {exc}"
    return path, None


def get_seccomp_docker_args(profile_path=None):
    """Resolve seccomp requirement into Docker arguments, failing closed on missing/invalid profiles.

    Returns (args_list, error_str).
    """
    req = profile_path
    if req is None:
        env_val = os.environ.get("SATRA_SECCOMP", "").strip().lower()
        if env_val in ("1", "true", "yes", "require", "required"):
            req = True
        elif os.environ.get("ASENT_SECCOMP_PROFILE"):
            req = os.environ["ASENT_SECCOMP_PROFILE"]

    if not req:
        return [], None

    target = SECCOMP_PROFILE if req is True else req
    path, err = validate_seccomp_profile(target)
    if err is not None:
        return [], err
    return ["--security-opt", f"seccomp={path}"], None



def _trusted_layout(base,trusted_tests_dir,pytest_ini,trusted_data=None,extra_tests=None):
    """/trusted = base pytest.ini (or an empty one) + the base tests as asent_assurance/ + each declared base data
    file at its project path (backend/satra/trusted_data.py, already checked); /asent = the plugin only."""
    trusted=Path(base)/'trusted';plugin=Path(base)/'asent'
    copy_tree(trusted_tests_dir,trusted/'asent_assurance')
    for rel,data in (trusted_data or {}).items():
        parts=PurePosixPath(rel).parts
        if not parts or parts[0] in RESERVED_TRUSTED or '..' in parts or PurePosixPath(rel).is_absolute():raise ValueError('trusted data path not allowed: '+rel)
        target=trusted.joinpath(*parts);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
    if pytest_ini is not None:shutil.copyfile(pytest_ini,trusted/'pytest.ini')
    else:(trusted/'pytest.ini').write_text('[pytest]\n')
    plugin.mkdir();shutil.copyfile(Path(__file__).with_name('trusted_run_plugin.py'),plugin/(TRUSTED_PLUGIN+'.py'))
    shutil.copyfile(Path(__file__).with_name('isolated_client.py'),plugin/'asent_satra_client.py')
    shutil.copyfile(Path(__file__).with_name('uds_protocol.py'),plugin/'uds_protocol.py')
    for name, source in (extra_tests or {}).items():
        if not isinstance(name, str) or not name.startswith('test_') or not name.endswith('.py') or '/' in name or '\\' in name:
            raise ValueError('extra trusted test must be a simple test_*.py filename')
        target = trusted/'asent_assurance'/name
        if target.exists():
            raise ValueError('extra trusted test filename already exists: '+name)
        target.write_bytes(source if isinstance(source, bytes) else str(source).encode('utf-8'))
    return trusted,plugin


# Results file (docs/satra/harness-isolation.md, step 2): a fresh directory outside the project copy, on
# tmpfs where the host has /dev/shm, mounted at /results. Read without following links, size-capped, and
# refused when it is not a JUnit report that agrees with pytest's exit code.
RESULTS_LIMIT=32*1024*1024


def _results_parent():
    shm=Path('/dev/shm')
    if os.name=='posix' and shm.is_dir() and os.access(shm,os.W_OK|os.X_OK):return shm,'tmpfs (/dev/shm)'
    return None,'temporary directory'


def _remove_results_files(work):
    removed=sorted(p.relative_to(work).as_posix() for p in Path(work).rglob('results.xml') if p.is_file())
    for name in removed:(Path(work)/name).unlink()
    return removed


def read_results(xml,exit_code):
    """JUnit file -> (tests, None), or (None, problem) when it is missing, not a regular file, too large,
    not a JUnit report, or contradicts the exit code (0 needs at least one test and no failure/error,
    1 needs at least one failure/error)."""
    return _load_results(xml,exit_code)[:2]


def _case(t):
    error=t.find('error');failure=t.find('failure');skip=t.find('skipped')
    status='ERROR' if error is not None else 'FAIL' if failure is not None else 'SKIP' if skip is not None else 'PASS'
    detail=error if error is not None else failure
    return {'name':t.attrib.get('name'),'classname':t.attrib.get('classname'),'status':status,'seconds':float(t.attrib.get('time',0)),'message':(detail.text or '')[-4000:] if detail is not None else ''}


def _load_results(xml,exit_code):
    # (tests, problem, raw bytes). O_NOFOLLOW: a symlink planted in /results is never followed on the host.
    try:fd=os.open(xml,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    except FileNotFoundError:return None,'results file missing',None
    except OSError:return None,'results file is not a regular file',None
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):return None,'results file is not a regular file',None
        if info.st_size>RESULTS_LIMIT:return None,'results file too large',None
        with os.fdopen(fd,'rb',closefd=False) as handle:data=handle.read(RESULTS_LIMIT+1)
    finally:os.close(fd)
    if len(data)>RESULTS_LIMIT:return None,'results file too large',None
    try:root=ET.fromstring(data)
    except ET.ParseError as e:return None,'results file is not valid XML: '+str(e),None
    if root.tag not in ('testsuites','testsuite'):return None,'results file is not a JUnit report',None
    try:tests=[_case(t) for t in root.iter('testcase')]
    except ValueError:return None,'results file has an invalid testcase',None
    bad=sum(t['status'] in ('FAIL','ERROR') for t in tests)
    if (exit_code==0 and (not tests or bad)) or (exit_code==1 and not bad):
        return None,'results file does not match pytest exit code %d'%exit_code,None
    return tests,None,data


def _trusted_test_targets(suite, selected):
    """Resolve selector stems against the frozen trusted suite; any mismatch runs the full suite."""
    test_dir = Path(suite) / 'asent_assurance'
    available = sorted(path.stem for path in test_dir.glob('test_*.py') if path.is_file())
    if selected == 'all':
        return ['asent_assurance']
    if isinstance(selected, str):
        requested = [selected]
    elif isinstance(selected, (set, frozenset, list, tuple)):
        requested = sorted({item for item in selected if isinstance(item, str)})
    else:
        requested = []
    # An empty or stale selection must never prune every test or silently run only a partial suite.
    if not requested or any(stem not in available for stem in requested):
        return ['asent_assurance']
    if set(requested) == set(available):
        return ['asent_assurance']
    return ['asent_assurance/' + stem + '.py' for stem in requested]


def run_pytest(root,output,selected='all',trusted=False,trusted_tests_dir=None,external=False,targets=None,pytest_ini=None,image='asent-sandbox:local',timeout=40,memory='512m',trusted_data=None,seccomp=None):
    # Gate runs pass external=True (never on the host, whatever the files), trusted_tests_dir (the
    # base .asent/ tests), targets (explicit project test paths), pytest_ini (the trusted ini), and
    # image/timeout/memory from backend.satra.project_image (the per-project image and base limits).
    # The defaults are the built-in demo's shared image and limits.
    # A trusted run with trusted_tests_dir in a container keeps the tests and ini outside the head
    # (_trusted_layout); every other run is unchanged. trusted_data ({path: bytes} from
    # backend.satra.trusted_data.collect on the base) is written next to the suite in that layout only.
    start=time.perf_counter();output=Path(output);output.mkdir(parents=True,exist_ok=True)
    caps=availability();engine=next((e for e in ('docker','podman') if caps[e]['available']),None)
    seccomp_args, seccomp_err = get_seccomp_docker_args(seccomp)
    if seccomp_err:
        return {'available':False,'exit_code':None,'reason':f'Seccomp security check failed: {seccomp_err}','tests':[]}
    if seccomp_args and not engine:
        return {'available':False,'exit_code':None,'reason':'Required SATRA seccomp profile cannot be applied without Docker or Podman','tests':[]}
    if not engine and (external or not permitted_builtin(root)):return {'available':False,'exit_code':None,'reason':'External/modified code requires Docker/Podman; host execution is limited to hash-pinned bundled sources','tests':[]}
    shm,location=_results_parent()
    with tempfile.TemporaryDirectory(prefix='asent-pytest-') as d,tempfile.TemporaryDirectory(prefix='asent-results-',dir=shm,ignore_cleanup_errors=True) as fresh:
        work=copy_tree(root,Path(d)/'project');results=Path(fresh)
        removed=_remove_results_files(work)
        generic=trusted_tests_dir is not None or targets is not None or pytest_ini is not None
        isolated=bool(engine) and trusted and trusted_tests_dir is not None
        if trusted and trusted_tests_dir is not None:
            if (work/'asent_assurance').exists():return {'available':False,'exit_code':None,'reason':'project already has an asent_assurance directory','tests':[]}
            suite=work
            if isolated:
                try:suite,plugin=_trusted_layout(d,trusted_tests_dir,pytest_ini,trusted_data)
                except ValueError as e:return {'available':False,'exit_code':None,'reason':str(e),'tests':[]}
            else:copy_tree(trusted_tests_dir,work/'asent_assurance')
            targets=_trusted_test_targets(suite,selected)
        elif targets is not None:targets=list(targets)
        elif trusted:
            testdir=work/'assurance';testdir.mkdir()
            shutil.copyfile(ROOT/'backend/satra/trusted_fixtures.py',testdir/'conftest.py')
            for name in ['security','functional']:shutil.copyfile(ROOT/f'backend/satra/trusted_{name}.py',testdir/f'test_{name}.py')
            targets=['assurance'] if selected=='all' else ['assurance/test_'+selected+'.py']
        else:targets=['tests'] if selected=='all' else ['tests/test_'+selected+'.py']
        ini='pytest.ini'
        if generic and not isolated:
            if pytest_ini is not None:shutil.copyfile(pytest_ini,work/'.asent-pytest.ini');ini='.asent-pytest.ini'
            elif not (work/'pytest.ini').is_file():ini=None
        args=['-q','-o','addopts=',*(['-c',str(work/ini)] if ini else []),'--junitxml='+str(results/'results.xml'),*targets]
        if isolated:
            # -P: /work (the cwd) is not put on sys.path; -s: no user site. -c/--rootdir/--confcutdir keep pytest's
            # config and conftest discovery inside /trusted; autoload off and no cacheprovider. The plugin then
            # appends the head to the end of sys.path (backend/satra/trusted_run_plugin.py).
            args=['-q','-o','addopts=','-c','/trusted/pytest.ini','--rootdir=/trusted','--confcutdir=/trusted','-p','no:cacheprovider','-p',TRUSTED_PLUGIN,
                  '--junitxml=/results/results.xml',*['/trusted/'+t for t in targets]]
            cmd=[engine,'run','--rm',*container_user_args(engine),'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',*seccomp_args,'--memory',memory,'--cpus','1','--pids-limit','64','--tmpfs','/tmp:rw,nosuid,size=64m',
                 '-v',str(work)+':/work:rw','-v',str(suite)+':/trusted:ro','-v',str(plugin)+':/asent:ro','-v',str(results)+':/results:rw','-w','/work',
                 '-e','PYTEST_DISABLE_PLUGIN_AUTOLOAD=1','-e','PYTHONPATH=/asent','-e','ASENT_SATRA_TRUSTED=/trusted','-e','ASENT_SATRA_HEAD=/work',image,*TRUSTED_PYTHON,*args]
        elif engine:
            args=['-q','-o','addopts=',*(['-c','/work/'+ini] if ini else []),'--junitxml=/results/results.xml',*targets]
            cmd=[engine,'run','--rm',*container_user_args(engine),'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',*seccomp_args,'--memory',memory,'--cpus','1','--pids-limit','64','--tmpfs','/tmp:rw,nosuid,size=64m','-v',str(work)+':/work:rw','-v',str(results)+':/results:rw','-w','/work','-e','PYTEST_DISABLE_PLUGIN_AUTOLOAD=1',image,'python','-m','pytest',*args]
        else:
            cmd=[sys.executable,'-I',str(ROOT/'backend/satra/runner_entry.py'),str(work),*args]
        env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':str(work),'LANG':'C.UTF-8','PYTEST_DISABLE_PLUGIN_AUTOLOAD':'1','PYTHONDONTWRITEBYTECODE':'1'}
        if os.name == 'nt':
            # Windows Python needs SystemRoot to initialize the Winsock provider used by TestClient.
            system_root = os.environ.get('SYSTEMROOT') or os.environ.get('SystemRoot')
            if system_root:
                env['SYSTEMROOT'] = system_root
        try:
            result=subprocess.run(cmd,cwd=work,env=env,text=True,capture_output=True,timeout=timeout)
            (output/'stdout.log').write_text(result.stdout);(output/'stderr.log').write_text(result.stderr)
            tests,problem,data=_load_results(results/'results.xml',result.returncode)
            backend=engine or 'HASH_PINNED_BUILTIN_SUBPROCESS'
            evidence={'backend':backend,'command':list(cmd),'results_location':location,'removed_results_files':removed,'seccomp_args':list(seccomp_args),'stdout':result.stdout[-10000:],'stderr':result.stderr[-2000:]}
            if problem:return {'available':False,'exit_code':None,'pytest_exit_code':result.returncode,'reason':problem,'tests':[],**evidence}
            (output/'junit.xml').write_bytes(data)
            isolation=('container with network none and seccomp' if seccomp_args else 'container with network none') if engine else 'Known bundled sources only; isolated temp workspace, sanitized environment, resource limits and network/process audit restrictions; not an arbitrary-code sandbox'
            return {'available':True,'exit_code':result.returncode,'tests':tests,'passed':sum(t['status']=='PASS' for t in tests),'failed':sum(t['status']=='FAIL' for t in tests),'errors':sum(t['status']=='ERROR' for t in tests),'skipped':sum(t['status']=='SKIP' for t in tests),'duration_ms':round((time.perf_counter()-start)*1000,2),'isolation':isolation,'junit_path':str(output/'junit.xml'),'junit_sha256':digest(data),**evidence}
        except Exception as e:return {'available':False,'exit_code':None,'reason':str(e),'tests':[]}
