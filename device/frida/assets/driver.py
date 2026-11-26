#!/usr/bin/env python3
"""ARTEX frida driver.

JSON-lines protocol: requests on stdin, exactly one response line per request on stdout.
    {"id":N,"op":...} -> {"id":N,"ok":true,"result":...} | {"id":N,"ok":false,"error":"..."}
Stdout carries protocol only; diagnostics go to stderr. Exits cleanly on EOF.
"""
import json
import os
import sys
import threading
import time
import traceback

PROBE_TIMEOUT = 8.0
MSG_CAP = 20000


class DriverError(Exception):
    pass


def describe(e):
    text = "%s: %s" % (type(e).__name__, e)
    stack = getattr(e, "stack", None)
    if stack:
        text += "\n" + str(stack)
    return text


def read_source(path):
    if not path:
        return None
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


class AgentSession(object):
    def __init__(self, sid, session, sources):
        self.id = sid
        self.session = session
        self.lock = threading.Lock()
        self.messages = []
        self.seq = 0
        self.scripts = []
        session.on("detached", self._on_detached)
        for index, source in enumerate(sources):
            script = session.create_script(source)
            script.on("message", self._on_message)
            script.load()
            self.scripts.append(script)
        self.script = self.scripts[0]

    def _post(self, data):
        with self.lock:
            self.seq += 1
            self.messages.append({"seq": self.seq, "time": time.time(), "data": data})
            if len(self.messages) > MSG_CAP:
                del self.messages[: len(self.messages) - MSG_CAP]

    def _on_message(self, message, data):
        kind = message.get("type")
        if kind == "send":
            payload = message.get("payload")
        elif kind == "error":
            payload = {k: message.get(k) for k in ("description", "stack", "fileName", "lineNumber", "columnNumber") if k in message}
            payload["type"] = "error"
        else:
            payload = {"type": kind or "log", "level": message.get("level"), "payload": message.get("payload")}
        self._post(payload)

    def _on_detached(self, reason, crash):
        self._post({"type": "detached", "reason": reason, "crash": crash})

    def since(self, cursor):
        with self.lock:
            return [m for m in self.messages if m["seq"] > cursor]

    def detach(self):
        try:
            self.session.detach()
        except Exception:
            pass


class State(object):
    def __init__(self):
        self.frida = None
        self.devices = {}
        self.sessions = {}
        self.next_session = 1
        self.lock = threading.Lock()

    def get_frida(self):
        if self.frida is None:
            import frida  # deferred: `ping` still answers when the module is broken
            self.frida = frida
        return self.frida

    def device(self, host, port):
        key = "%s:%d" % (host, port)
        with self.lock:
            device = self.devices.get(key)
            if device is None:
                device = self.get_frida().get_device_manager().add_remote_device(key)
                self.devices[key] = device
        return device

    def drop_device(self, host, port):
        key = "%s:%d" % (host, port)
        with self.lock:
            device = self.devices.pop(key, None)
        if device is not None:
            try:
                device.close()
            except Exception:
                pass


STATE = State()


def op_ping(req):
    frida = STATE.get_frida()
    return {"frida": frida.__version__, "python": sys.version.split()[0], "protocol": 1}


def op_probe(req):
    host, port = req["host"], int(req["port"])
    box = {}

    def work():
        try:
            device = STATE.device(host, port)
            processes = device.enumerate_processes()
            version = getattr(device, "version", None)
            box["result"] = {
                "running": True,
                "version": version if isinstance(version, str) else "",
                "processes": len(processes),
                "error": "",
            }
        except BaseException as e:  # any failure means "no server reachable"
            STATE.drop_device(host, port)
            box["result"] = {"running": False, "version": "", "processes": 0, "error": describe(e)}

    worker = threading.Thread(target=work)
    worker.daemon = True
    worker.start()
    worker.join(PROBE_TIMEOUT)
    if worker.is_alive():
        STATE.drop_device(host, port)
        return {"running": False, "version": "", "processes": 0, "error": "timeout after %ss" % PROBE_TIMEOUT}
    return box["result"]


def op_attach(req):
    host, port, pkg = req["host"], int(req["port"]), req["pkg"]
    spawn = bool(req.get("spawn"))
    device = STATE.device(host, port)
    pid = req.get("pid")
    spawned = False
    if spawn:
        pid = spawn_process(device, pkg)
        spawned = True
    elif not pid:
        pid = device.get_process(pkg).pid
    session = device.attach(pid)
    try:
        sources = []
        # Frida 17+ no longer builds the Java bridge into the agent runtime. When the
        # host names a bridge bundle, it goes ahead of the agent in the same script:
        # the bundle declares `bridge`, which the agent reads as `Java`.
        bridge = read_source(req.get("bridge_path"))
        for path in (req.get("script_path"), req.get("extra_script_path")):
            source = read_source(path)
            if source is None:
                continue
            if bridge is not None:
                source = bridge + "\nvar Java = bridge;\n" + source
                bridge = None
            sources.append(source)
        with STATE.lock:
            sid = STATE.next_session
            STATE.next_session += 1
            agent = AgentSession(sid, session, sources)
            STATE.sessions[sid] = agent
        if spawned:
            device.resume(pid)
    except BaseException:
        try:
            session.detach()
        except Exception:
            pass
        raise
    return {"session": agent.id, "pid": pid, "spawned": spawned, "java_bridge": bool(req.get("bridge_path"))}


def spawn_process(device, pkg):
    try:
        return device.spawn(pkg)
    except TypeError:  # stubs / older bindings that take an argv list
        return device.spawn([pkg])


def agent_for(req):
    sid = req.get("session")
    with STATE.lock:
        agent = STATE.sessions.get(sid)
    if agent is None:
        raise DriverError("unknown session %r" % (sid,))
    return agent


def op_call(req):
    agent = agent_for(req)
    export = req.get("export")
    if not export:
        raise DriverError("missing export")
    # frida exposes rpc exports as attributes of exports_sync (exports_sync.ping());
    # the object is not subscriptable.
    exports = getattr(agent.script, "exports_sync", None)
    if exports is None:
        raise DriverError("script has no exports_sync")
    fn = getattr(exports, export, None)
    if fn is None:
        raise DriverError("script has no rpc export %r" % export)
    args = req.get("args") or []
    return fn(*args)


def op_messages(req):
    return agent_for(req).since(int(req.get("since") or 0))


def op_detach(req):
    sid = req.get("session")
    with STATE.lock:
        agent = STATE.sessions.pop(sid, None)
    if agent is None:
        return {"detached": False}
    agent.detach()
    return {"detached": True}


OPS = {
    "ping": op_ping,
    "probe": op_probe,
    "attach": op_attach,
    "call": op_call,
    "messages": op_messages,
    "detach": op_detach,
}


def emit(resp):
    try:
        sys.stdout.write(json.dumps(resp, default=str) + "\n")
        sys.stdout.flush()
    except (BrokenPipeError, OSError):
        os._exit(0)


def handle(line):
    rid = None
    try:
        req = json.loads(line)
        if not isinstance(req, dict):
            raise DriverError("request must be a JSON object")
        rid = req.get("id")
        handler = OPS.get(req.get("op"))
        if handler is None:
            raise DriverError("unknown op %r" % (req.get("op"),))
        emit({"id": rid, "ok": True, "result": handler(req)})
    except BaseException as e:  # every request gets exactly one response
        traceback.print_exc(file=sys.stderr)
        emit({"id": rid, "ok": False, "error": describe(e)})


def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if line:
            handle(line)
    with STATE.lock:
        agents = list(STATE.sessions.values())
        STATE.sessions.clear()
    for agent in agents:
        agent.detach()
    try:
        sys.stdout.flush()
    except Exception:
        pass
    os._exit(0)  # do not wait for frida's reactor thread


if __name__ == "__main__":
    main()
