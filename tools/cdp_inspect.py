"""
cdp_inspect.py — CDP Live Inspector for VS Code / Electron apps
===============================================================
Run this BEFORE the fuzzer to see exactly what CDP sees in the target.
Dumps: all targets, all iframes, all inputs found by every selector,
Monaco editor state, and the active element.

Usage:
  python cdp_inspect.py --port 9222
  python cdp_inspect.py --port 9222 --full   (dumps entire document.body.innerHTML)
"""

import json
import sys
import argparse
import urllib.request
import urllib.error

try:
    import websocket
except ImportError:
    sys.exit("ERROR: pip install websocket-client")


# ══════════════════════════════════════════════════════════════════════════════

def fetch_json(url):
    try:
        r = urllib.request.urlopen(url, timeout=5)
        return json.loads(r.read().decode())
    except Exception as e:
        print(f"[!] HTTP failed: {e}")
        return None


def ws_send(ws, method, params=None, msg_id=1):
    payload = json.dumps({'id': msg_id, 'method': method, 'params': params or {}})
    ws.send(payload)
    deadline_count = 0
    while deadline_count < 50:
        raw = ws.recv()
        resp = json.loads(raw)
        if resp.get('id') == msg_id:
            return resp
        deadline_count += 1
    return None


def evaluate(ws, expr, msg_id):
    resp = ws_send(ws, 'Runtime.evaluate', {
        'expression':    expr,
        'returnByValue': True,
        'awaitPromise':  False,
    }, msg_id)
    if not resp:
        return None, 'no_response'
    result = resp.get('result', {}).get('result', {})
    if result.get('type') == 'object' and result.get('subtype') == 'error':
        return None, result.get('description', 'js_error')
    return result.get('value'), None


def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print('='*60)


# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port',  type=int, default=9222)
    parser.add_argument('--host',  default='127.0.0.1')
    parser.add_argument('--full',  action='store_true', help='Dump full body HTML')
    args = parser.parse_args()

    base = f"http://{args.host}:{args.port}"

    # ── 1. List all CDP targets ───────────────────────────────────────────────
    section("ALL CDP TARGETS")
    targets = fetch_json(f"{base}/json")
    if not targets:
        print("[!] No targets — is VS Code running with --remote-debugging-port?")
        sys.exit(1)

    for i, t in enumerate(targets):
        print(f"  [{i}] type={t.get('type','?'):12} title={t.get('title','')[:50]}")
        print(f"       url={t.get('url','')[:70]}")
        ws_url = t.get('webSocketDebuggerUrl', '')
        print(f"       ws ={ws_url[:70]}")
        print()

    # ── 2. Pick page targets only ─────────────────────────────────────────────
    pages = [t for t in targets if t.get('type') == 'page' and t.get('webSocketDebuggerUrl')]
    if not pages:
        pages = [t for t in targets if t.get('webSocketDebuggerUrl')]

    print(f"[+] {len(pages)} connectable target(s)")

    # ── 3. Inspect each page target ───────────────────────────────────────────
    for page_idx, target in enumerate(pages):
        ws_url = target['webSocketDebuggerUrl']
        title  = target.get('title', '')[:50]
        url    = target.get('url', '')[:70]

        section(f"TARGET [{page_idx}]: {title}")
        print(f"  url: {url}")
        print(f"  ws : {ws_url}")

        try:
            ws = websocket.create_connection(
                ws_url,
                timeout=10,
                origin=f"http://{args.host}:{args.port}",
                headers={'Host': f"{args.host}:{args.port}"}
            )
        except Exception as e:
            print(f"  [!] WebSocket connect failed: {e}")
            continue

        mid = 1

        # ── document title / readyState ───────────────────────────────────
        val, err = evaluate(ws, "document.title + ' | ' + document.readyState", mid); mid+=1
        print(f"\n  document: {val or err}")

        # ── active element ────────────────────────────────────────────────
        val, err = evaluate(ws, """
            (function(){
                var e = document.activeElement;
                if (!e) return 'none';
                return e.tagName + ' class=' + e.className + ' id=' + e.id;
            })()
        """, mid); mid+=1
        print(f"  activeElement: {val or err}")

        # ── iframe count ──────────────────────────────────────────────────
        val, err = evaluate(ws, "document.querySelectorAll('iframe, webview').length", mid); mid+=1
        print(f"  iframes/webviews: {val}")

        # ── list iframes ──────────────────────────────────────────────────
        val, err = evaluate(ws, """
            (function(){
                var frames = document.querySelectorAll('iframe, webview');
                var out = [];
                frames.forEach(function(f, i){
                    out.push({
                        index: i,
                        src: f.src || f.getAttribute('src') || '',
                        id: f.id || '',
                        className: f.className || ''
                    });
                });
                return out;
            })()
        """, mid); mid+=1
        if val:
            print(f"  iframe list:")
            for f in val:
                print(f"    [{f['index']}] src={f['src'][:60]}  id={f['id']}  class={f['className'][:40]}")

        # ── standard input selectors ──────────────────────────────────────
        print(f"\n  --- Standard input selectors ---")
        standard_selectors = [
            "input",
            "textarea",
            "[contenteditable='true']",
            "[role='textbox']",
            "[role='searchbox']",
            "[role='combobox']",
            "input:not([type='hidden'])",
        ]
        for sel in standard_selectors:
            val, err = evaluate(ws, f"document.querySelectorAll({json.dumps(sel)}).length", mid); mid+=1
            print(f"    {sel:<45} → {val if err is None else '(err: '+str(err)+')'}")

        # ── Monaco specific selectors ─────────────────────────────────────
        print(f"\n  --- Monaco / VS Code selectors ---")
        monaco_selectors = [
            ".monaco-editor",
            ".monaco-editor .inputarea",
            ".quick-input-widget",
            ".quick-input-widget input",
            ".search-widget input",
            ".monaco-inputbox input",
            ".suggest-widget",
            ".terminal-wrapper textarea",
            ".scm-editor textarea",
            "[aria-label='Find'] input",
            ".editor-container",
            ".part.editor",
        ]
        for sel in monaco_selectors:
            val, err = evaluate(ws, f"document.querySelectorAll({json.dumps(sel)}).length", mid); mid+=1
            print(f"    {sel:<45} → {val if err is None else '(err: '+str(err)+')'}")

        # ── Monaco inputarea details ──────────────────────────────────────
        val, err = evaluate(ws, """
            (function(){
                var el = document.querySelector('.monaco-editor .inputarea');
                if (!el) return 'NOT FOUND';
                var s = window.getComputedStyle(el);
                var r = el.getBoundingClientRect();
                return {
                    tagName:   el.tagName,
                    className: el.className,
                    value:     el.value ? el.value.substring(0,50) : '',
                    display:   s.display,
                    visibility:s.visibility,
                    opacity:   s.opacity,
                    position:  s.position,
                    width:     r.width,
                    height:    r.height,
                    top:       r.top,
                    left:      r.left,
                };
            })()
        """, mid); mid+=1
        print(f"\n  Monaco .inputarea details:")
        if isinstance(val, dict):
            for k, v in val.items():
                print(f"    {k:<12}: {v}")
        else:
            print(f"    {val or err}")

        # ── Try writing to Monaco inputarea ───────────────────────────────
        print(f"\n  --- Write attempts on .monaco-editor .inputarea ---")

        # Attempt 1: direct .value set
        val, err = evaluate(ws, """
            (function(){
                var el = document.querySelector('.monaco-editor .inputarea');
                if (!el) return 'NOT_FOUND';
                el.focus();
                el.value = 'FUZZ_TEST_1';
                return 'set_value: ' + el.value;
            })()
        """, mid); mid+=1
        print(f"  [1] direct .value set        → {val or err}")

        # Attempt 2: nativeInputValueSetter
        val, err = evaluate(ws, """
            (function(){
                var el = document.querySelector('.monaco-editor .inputarea');
                if (!el) return 'NOT_FOUND';
                el.focus();
                var s = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
                if (s && s.set) s.set.call(el, 'FUZZ_TEST_2');
                el.dispatchEvent(new Event('input', {bubbles:true}));
                return 'native_setter: ' + el.value;
            })()
        """, mid); mid+=1
        print(f"  [2] nativeInputValueSetter   → {val or err}")

        # Attempt 3: execCommand insertText
        val, err = evaluate(ws, """
            (function(){
                var el = document.querySelector('.monaco-editor .inputarea');
                if (!el) return 'NOT_FOUND';
                el.focus();
                el.select();
                var ok = document.execCommand('insertText', false, 'FUZZ_TEST_3');
                return 'execCommand: ' + ok + ' value=' + el.value.substring(0,30);
            })()
        """, mid); mid+=1
        print(f"  [3] execCommand insertText   → {val or err}")

        # Attempt 4: Input.dispatchKeyEvent via CDP
        print(f"  [4] CDP Input.dispatchKeyEvent (typing 'X')...")
        # First focus the inputarea
        evaluate(ws, "document.querySelector('.monaco-editor .inputarea') && document.querySelector('.monaco-editor .inputarea').focus()", mid); mid+=1
        resp = ws_send(ws, 'Input.dispatchKeyEvent', {
            'type': 'keyDown', 'key': 'X', 'text': 'X',
            'unmodifiedText': 'X', 'keyCode': 88, 'windowsVirtualKeyCode': 88,
        }, mid); mid+=1
        resp2 = ws_send(ws, 'Input.dispatchKeyEvent', {
            'type': 'char', 'key': 'X', 'text': 'X',
            'unmodifiedText': 'X', 'keyCode': 88, 'windowsVirtualKeyCode': 88,
        }, mid); mid+=1
        print(f"    keyDown result: {'OK' if resp and 'error' not in resp else resp}")

        # Attempt 5: Input.insertText (Chrome 77+)
        print(f"  [5] CDP Input.insertText...")
        evaluate(ws, "document.querySelector('.monaco-editor .inputarea') && document.querySelector('.monaco-editor .inputarea').focus()", mid); mid+=1
        resp = ws_send(ws, 'Input.insertText', {'text': 'FUZZ_TEST_5'}, mid); mid+=1
        print(f"    insertText result: {'OK' if resp and 'error' not in resp else resp}")

        # ── full body dump ────────────────────────────────────────────────
        if args.full:
            val, err = evaluate(ws, "document.body ? document.body.innerHTML.substring(0, 3000) : 'no body'", mid); mid+=1
            print(f"\n  --- body HTML (first 3000 chars) ---")
            print(val or err)

        ws.close()
        print(f"\n  [done] target [{page_idx}]")

    section("INSPECTION COMPLETE")
    print("Look for:")
    print("  - Which selectors return > 0")
    print("  - Which write attempt shows the text appearing in VS Code")
    print("  - Whether iframes/webviews are present (content may be inside them)")


if __name__ == '__main__':
    main()
