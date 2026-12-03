import os
import stat
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

# Same budget as orchestrator.hashing.files: a commit larger than this cannot be snapshotted anyway.
EXPORT_MAX_FILES=15000
EXPORT_MAX_BYTES=120*1024*1024

def git(path,*args,decode_errors='strict'):
    env={**os.environ,'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'GIT_TERMINAL_PROMPT':'0'}
    p=subprocess.run(['git','-c','core.hooksPath=/dev/null','-c','protocol.file.allow=always',*args],cwd=path,env=env,text=True,errors=decode_errors,capture_output=True,timeout=30)
    if p.returncode:raise RuntimeError(p.stderr.strip())
    return p.stdout.strip()

def init_repo(path):
    git(path,'init');git(path,'checkout','-b','baseline');git(path,'config','user.name','ASENT Local');git(path,'config','user.email','asent@localhost')
    git(path,'add','--all');git(path,'commit','--allow-empty','-m','Trusted baseline')
    return git(path,'rev-parse','HEAD')

def diff(path,baseline):
    # Include new files in the candidate diff without committing them.
    # This display-only diff can include binary-ish files that Git presents as
    # text, so decode undecodable bytes safely instead of aborting analysis.
    git(path,'add','--all',decode_errors='replace')
    return git(path,'diff','--cached','--no-ext-diff',baseline,'--',decode_errors='replace')


def _git_env(path):
    # No system/global config, no prompts, and no discovery of a repository above `path`.
    return {**os.environ,'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'GIT_TERMINAL_PROMPT':'0',
            'GIT_CEILING_DIRECTORIES':str(Path(path).resolve().parent)}

def _git_raw(path,*args,input=None,extra_env=None):
    env=_git_env(path)
    if extra_env:env.update(extra_env)
    p=subprocess.run(['git','-c','core.hooksPath=/dev/null',*args],cwd=path,env=env,input=input,capture_output=True,timeout=120)
    if p.returncode:raise RuntimeError(p.stderr.decode('utf-8','replace').strip())
    return p.stdout

def resolve_commit(repository,ref):
    """Full SHA of the commit `ref` names in the work tree at `repository`; ValueError otherwise.

    `repository` must be the top level of a non-bare repository itself (a directory inside some other
    repository is refused), and `ref` must not look like an option.
    """
    root=Path(repository)
    if not root.is_dir():raise ValueError(f'not a directory: {root}')
    try:top=_git_raw(root,'rev-parse','--show-toplevel').decode().strip()
    except RuntimeError:raise ValueError(f'not a git repository: {root}') from None
    if Path(top).resolve()!=root.resolve():raise ValueError(f'not a git repository top level: {root} (top level is {top})')
    if not isinstance(ref,str) or not ref.strip() or ref.startswith('-') or ':' in ref or '\0' in ref:
        raise ValueError(f'unsupported ref: {ref!r}')
    try:return _git_raw(root,'rev-parse','--verify','--quiet','--end-of-options',ref+'^{commit}').decode().strip()
    except RuntimeError:raise ValueError(f'unknown commit: {ref!r} (a shallow clone may not contain it)') from None

def export_worktree(repository,dest):
    """Export staged, unstaged, and non-ignored untracked files without changing the worktree or Git database.

    Uses a private temporary index and object database that borrows existing objects read-only. The repository's
    index, refs, worktree, and object database are untouched. Symlinks, special files, unsafe names, and snapshots
    over the normal export budget are refused. Returns the exact candidate tree hash.
    """
    root = Path(repository).resolve()
    if resolve_commit(root, "HEAD") is None:
        raise ValueError("worktree has no HEAD commit")
    with tempfile.TemporaryDirectory(prefix="asent-worktree-index-") as temporary:
        temp = Path(temporary)
        index = temp / "index"
        objects = temp / "objects"
        objects.mkdir()
        git_dir = _git_raw(root, "rev-parse", "--git-common-dir").decode().strip()
        git_dir = str((root / git_dir).resolve()) if not Path(git_dir).is_absolute() else git_dir
        env = {**_git_env(root), "GIT_INDEX_FILE": str(index), "GIT_OBJECT_DIRECTORY": str(objects),
               "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(Path(git_dir) / "objects")}

        def run(*args, input=None):
            proc = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=root, env=env,
                                  input=input, capture_output=True, timeout=120)
            if proc.returncode:
                raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip())
            return proc.stdout

        run("read-tree", "--empty")
        names = _git_raw(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z").split(b"\0")
        count = total = 0
        for raw_name in names:
            if not raw_name:
                continue
            try:
                name = raw_name.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError(f"path is not UTF-8: {raw_name!r}") from None
            parts = PurePosixPath(name).parts
            if name.startswith("/") or ".." in parts or ".git" in parts:
                raise ValueError(f"unsupported worktree path: {name}")
            source = root.joinpath(*parts)
            try:
                info = source.lstat()
            except FileNotFoundError:
                continue  # deleted tracked path
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"symlink in worktree: {name} (symlinks are not analysed)")
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"non-regular file in worktree: {name}")
            count += 1
            total += info.st_size
            if count > EXPORT_MAX_FILES or total > EXPORT_MAX_BYTES:
                raise ValueError(f"worktree exceeds the export budget of {EXPORT_MAX_FILES} files / {EXPORT_MAX_BYTES} bytes")
            blob = run("hash-object", "-w", "--no-filters", "--stdin", input=source.read_bytes()).decode().strip()
            mode = "100755" if info.st_mode & 0o111 else "100644"
            run("update-index", "--add", "--cacheinfo", mode, blob, name)
        tree = run("write-tree").decode().strip()
        export_tree(root, tree, dest, object_env={"GIT_OBJECT_DIRECTORY": str(objects),
                                                  "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(Path(git_dir) / "objects")})
        return tree


def export_commit(repository,sha,dest,paths=None):
    """Write the exact blobs of commit or tree `sha` into the new directory `dest` and return it."""
    return export_tree(repository, sha, dest, paths)


def export_tree(repository,sha,dest,paths=None,object_env=None):
    """Write the exact blobs of tree `sha` into the new directory `dest` and return it.

    Read with `ls-tree` and `cat-file`, not `archive` or `checkout`: the repository's own attributes
    (`export-ignore`, `export-subst`, eol, filters) cannot hide or rewrite a file, and no hook runs.
    Symlinks, submodules, unsafe paths and over-budget trees raise ValueError (the gate: REVIEW).
    `paths` (top-level-relative, e.g. ['.asent']) limits the export to those files and directories;
    None exports the whole commit. The same checks apply to what is exported.
    """
    dest=Path(dest)
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):raise ValueError(f'export destination is not a new directory: {dest}')
    if paths is not None and (not paths or not all(isinstance(p,str) and p and not p.startswith(('-','/')) and ':' not in p
                                                    and '..' not in PurePosixPath(p).parts for p in paths)):
        raise ValueError(f'unsupported export paths: {paths!r}')
    pathspec=[] if paths is None else ['--',*paths]
    listing=_git_raw(repository,'ls-tree','-r','-l','-z','--full-tree',sha,*pathspec,extra_env=object_env)
    entries=[];total=0
    for item in listing.split(b'\0'):
        if not item:continue
        meta,raw_name=item.split(b'\t',1);mode,kind,obj,size=meta.split()
        try:name=raw_name.decode('utf-8')
        except UnicodeDecodeError:raise ValueError(f'path is not UTF-8: {raw_name!r}') from None
        if mode==b'120000':raise ValueError(f'symlink in commit: {name} (symlinks are not analysed)')
        if mode==b'160000' or kind==b'commit':raise ValueError(f'submodule in commit: {name} (submodule content is not analysed)')
        parts=PurePosixPath(name).parts
        if kind!=b'blob' or name.startswith('/') or '..' in parts or '.git' in parts:raise ValueError(f'unsupported tree entry: {name}')
        entries.append((name,obj,mode==b'100755',int(size)));total+=int(size)
        if len(entries)>EXPORT_MAX_FILES or total>EXPORT_MAX_BYTES:
            raise ValueError(f'commit exceeds the export budget of {EXPORT_MAX_FILES} files / {EXPORT_MAX_BYTES} bytes')
    dest.mkdir(parents=True,exist_ok=True)
    if not entries:return dest
    data=_git_raw(repository,'cat-file','--batch',input=b''.join(obj+b'\n' for _,obj,_,_ in entries),extra_env=object_env)
    position=0
    for name,obj,executable,size in entries:
        end=data.index(b'\n',position);header=data[position:end].split()
        if header!=[obj,b'blob',str(size).encode()]:raise ValueError(f'unexpected object for {name}: {header!r}')
        content=data[end+1:end+1+size];position=end+1+size+1
        target=dest/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(content)
        os.chmod(target,0o755 if executable else 0o644)
    return dest
