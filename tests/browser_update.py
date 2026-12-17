"""A browser that updates itself while it runs (Chrome does) keeps working with otto: the process that passed
the full signature check is remembered in the vault by what the kernel says about it (pid, start time, the
hash of its code), so once its files on disk are a newer version, that same process still counts, even after
otto restarts. A process that never passed the check doesn't: a self-signed fake with a real app put under it
on disk is refused.
The stand-in browser is a tiny app, built here in two versions and signed with the Developer ID that signs
otto's releases (it has to be in this Mac's keychain). Its files are replaced by the newer version's while it
runs, the way Chrome's updater does it.
Usage: python3 tests/browser_update.py <otto binary>"""
import json, os, shutil, struct, subprocess, sys, tempfile, threading, time

exe = os.path.abspath(sys.argv[1])
repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIGIN = "chrome-extension://iphednfmmkainniibplfpnchaigilkgg/"
home = tempfile.mkdtemp(prefix="obu-", dir="/tmp")  # short: the socket path must fit in 104 bytes
env = dict(os.environ, OTTO_HOME=home)
env.pop("OTTO_DEV_BROWSER", None)
identity = subprocess.run(["bash", "-c", f". {repo}/tools/certs.sh; release_identity"], capture_output=True, text=True).stdout.strip()
if not identity:
    sys.exit("no Developer ID Application certificate in the keychain")

# ---- the stand-in browser: starts otto's browser helper the way a browser does, each time the test asks ----
SOURCE = r"""
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static const char *version = "stand-in browser " VERSION;
int main(int argc, char **argv) {
    (void)argc;
    char go[1024], out[1024], done[1024], stop[1024];
    snprintf(stop, sizeof stop, "%s/stop", argv[3]);
    for (int i = 1;; i++) {
        snprintf(go, sizeof go, "%s/go-%d", argv[3], i);
        snprintf(out, sizeof out, "%s/out-%d", argv[3], i);
        snprintf(done, sizeof done, "%s/done-%d", argv[3], i);
        while (access(go, F_OK) != 0) {
            if (access(stop, F_OK) == 0) return version[0] == 0;
            usleep(50000);
        }
        int in[2];
        pipe(in);
        int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, in[0], 0);
        posix_spawn_file_actions_adddup2(&fa, fd, 1);
        posix_spawn_file_actions_addclose(&fa, in[1]);
        pid_t child;
        char *args[] = {argv[1], argv[2], NULL};
        posix_spawn(&child, argv[1], &fa, NULL, args, environ);
        close(in[0]);
        close(fd);
        sleep(2);
        kill(child, SIGTERM);
        waitpid(child, NULL, 0);
        close(in[1]);
        close(open(done, O_WRONLY | O_CREAT, 0644));
    }
}
"""
PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.alfaoz.otto.test-browser</string>
<key>CFBundleExecutable</key><string>Browser</string>
<key>CFBundleName</key><string>Stand-in Browser</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>{v}</string>
<key>CFBundleVersion</key><string>{v}</string>
</dict></plist>
"""
build = os.path.join(home, "build")
os.makedirs(build)
with open(os.path.join(build, "browser.c"), "w") as f:
    f.write(SOURCE)

def make(version, sign):
    app = os.path.join(build, f"v{version}-{'real' if sign == identity else 'adhoc'}", "Browser.app")
    os.makedirs(os.path.join(app, "Contents", "MacOS"))
    with open(os.path.join(app, "Contents", "Info.plist"), "w") as f:
        f.write(PLIST.format(v=version))
    subprocess.run(["cc", "-O2", f'-DVERSION="{version}"', "-o", os.path.join(app, "Contents", "MacOS", "Browser"),
                    os.path.join(build, "browser.c")], check=True)
    subprocess.run(["codesign", "--force", "--options", "runtime", "--sign", sign, app], check=True, capture_output=True)
    return app

v1, v2, fake = make(1, identity), make(2, identity), make(1, "-")

def place(app, where):
    dest = os.path.join(home, where, "Browser.app")
    os.makedirs(os.path.dirname(dest))
    shutil.copytree(app, dest, symlinks=True)
    return dest

def update(running, newer):
    """The newer version's files go in place of the running one's, each by rename, like an updater does."""
    for root, _, files in os.walk(newer):
        for name in files:
            src = os.path.join(root, name)
            dst = os.path.join(running, os.path.relpath(src, newer))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst + ".new")
            os.replace(dst + ".new", dst)

class Browser:
    def __init__(self, app):
        self.ctl = tempfile.mkdtemp(dir=home)
        self.p = subprocess.Popen([os.path.join(app, "Contents", "MacOS", "Browser"), exe, ORIGIN, self.ctl], env=env)
        self.n = 0

    def connect(self):
        """Start the helper and return the service's first answer to the extension."""
        self.n += 1
        open(os.path.join(self.ctl, f"go-{self.n}"), "w").close()
        done = os.path.join(self.ctl, f"done-{self.n}")
        for _ in range(200):
            if os.path.exists(done):
                break
            time.sleep(0.05)
        raw = open(os.path.join(self.ctl, f"out-{self.n}"), "rb").read()
        if len(raw) < 4:
            return {"error": "no answer"}
        n = struct.unpack("=I", raw[:4])[0]
        return json.loads(raw[4:4 + n])

    def stop(self):
        open(os.path.join(self.ctl, "stop"), "w").close()
        self.p.wait(5)

# ---- the service, and the app's side of it: whether the user allows a browser ----
answer = {"approve_browser": True}
asked = []
app = {}

def start():
    p = subprocess.Popen([exe, "daemon"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         env=env, text=True, bufsize=1)
    app.update(p=p, waiting={}, nid=0, lock=threading.Lock())
    threading.Thread(target=reader, args=(p,), daemon=True).start()
    call("unlock", {"password": "test-key", "create": True})

def send(obj):
    with app["lock"]:
        app["p"].stdin.write(json.dumps(obj) + "\n")
        app["p"].stdin.flush()

def reader(p):
    for line in p.stdout:
        m = json.loads(line)
        if m["type"] == "res" and m["id"] in app["waiting"]:
            app["waiting"][m["id"]][1] = m
            app["waiting"][m["id"]][0].set()
        elif m["type"] == "req":
            asked.append((m["op"], m["args"]))
            send({"type": "res", "id": m["id"], "ok": True, "result": {"approved": answer.get(m["op"], False)}})

def call(op, args=None):
    app["nid"] += 1
    i = app["nid"]
    ev = threading.Event()
    app["waiting"][i] = [ev, None]
    send({"type": "req", "id": i, "op": op, "args": args or {}})
    ev.wait(10)
    m = app["waiting"].pop(i)[1]
    if not m["ok"]:
        raise RuntimeError(m["error"]["message"])
    return m["result"]

def stop():
    app["p"].stdin.close()
    app["p"].wait(5)

ok = fail = 0
def check(what, cond, extra=""):
    global ok, fail
    print(("  ok   " if cond else "  FAIL ") + what + (f"  [{extra}]" if extra and not cond else ""))
    ok, fail = ok + bool(cond), fail + (not cond)

def connected(r):
    return r.get("data", {}).get("connected") is True

def codesign_ok(target):
    return subprocess.run(["codesign", "--verify", str(target)], capture_output=True).returncode == 0

start()
print("1. the browser connects, and the user allows it")
running = place(v1, "chrome")
b = Browser(running)
r = b.connect()
check("asked once, allowed, connected", [o for o, _ in asked] == ["approve_browser"] and connected(r), json.dumps(r))

print("2. it updates itself on disk while it runs")
update(running, v2)
check("codesign can't vouch for the running browser any more", not codesign_ok(b.p.pid))
check("what's on disk now is the newer version, validly signed", codesign_ok(running))
r = b.connect()
check("that same process still connects: no relaunch, nobody asked", connected(r) and len(asked) == 1, json.dumps(r))

print("3. after otto restarts (an update of otto), it still does")
stop()
start()
r = b.connect()
check("connects, nobody asked", connected(r) and len(asked) == 1, json.dumps(r))

print("4. taking the yes back still counts")
call("forget_browser", {"bundle": "dev.alfaoz.otto.test-browser"})
r = b.connect()
check("refused", not connected(r) and len(asked) == 1, json.dumps(r))
b.stop()

print("5. relaunched, it's the newer version: checked in full again")
asked.clear()
b = Browser(running)
r = b.connect()
check("asked, allowed, connected", [o for o, _ in asked] == ["approve_browser"] and connected(r), json.dumps(r))
b.stop()

print("6. a fake never checked in full doesn't count, even with the real app put under it")
asked.clear()
put = place(fake, "fake")
f = Browser(put)
r = f.connect()
check("the self-signed fake is refused", not connected(r) and asked == [], json.dumps(r))
update(put, v2)
check("the real app is on disk under it now", codesign_ok(put))
r = f.connect()
check("still refused, nobody asked", not connected(r) and asked == [], json.dumps(r))
f.stop()

stop()
subprocess.run(["rm", "-rf", home])
print(f"{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
