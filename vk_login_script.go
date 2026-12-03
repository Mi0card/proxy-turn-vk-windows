package main

// vkLoginJS runs in every document of the VK login WebView. After a successful
// login VK redirects from /login to a normal page; there we POST the small
// web_token form to login.vk.* (the browser attaches the session cookies) and
// read access_token from the JSON response document.
const vkLoginJS = `
(function() {
    if (window.__wdttVkLoginInstalled) return;
    window.__wdttVkLoginInstalled = true;

    function sendToken(t) {
        try { window.wdttVkToken(String(t)); } catch (e) {}
    }
    function sendError(e) {
        try { window.wdttVkError(String(e)); } catch (e) {}
    }

    function parseWebToken() {
        var text = (document.body && document.body.innerText) || '';
        text = text.trim();
        if (text.charAt(0) !== '{') return false;
        try {
            var j = JSON.parse(text);
            var t = j && j.data && j.data.access_token;
            if (t) { sendToken(t); return true; }
        } catch (e) {}
        return false;
    }

    function submitWebToken(domain) {
        if (document.getElementById('__wdtt_webtoken_form')) return;
        var f = document.createElement('form');
        f.id = '__wdtt_webtoken_form';
        f.method = 'POST';
        f.action = 'https://login.' + domain + '/?act=web_token';
        [['version', '1'], ['app_id', '6287487'], ['access_token', '']].forEach(function(p) {
            var i = document.createElement('input');
            i.type = 'hidden';
            i.name = p[0];
            i.value = p[1];
            f.appendChild(i);
        });
        document.body.appendChild(f);
        f.submit();
    }

    function run() {
        var host = (location.hostname || '').toLowerCase();
        if (host === 'login.vk.com' || host === 'login.vk.ru') {
            if (parseWebToken()) return;
            var body = ((document.body && document.body.innerText) || '').trim();
            if (body.charAt(0) === '{') {
                // No VK session: go back to the normal login page.
                setTimeout(function() { location.href = 'https://vk.com/login'; }, 600);
            }
            return;
        }
        if (/(^|\.)vk\.(com|ru)$/.test(host)) {
            if (/(^|\/)login(\/|$)/.test(location.pathname) || host.indexOf('id.vk.') === 0) return;
            if (!document.getElementById('__wdtt_vk_continue')) {
                var b = document.createElement('button');
                b.id = '__wdtt_vk_continue';
                b.textContent = 'Продолжить вход';
                b.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483647;padding:10px 16px;border:0;border-radius:8px;background:#2787f5;color:#fff;font:600 14px sans-serif;cursor:pointer';
                b.onclick = function() { submitWebToken(host.slice(-3) === '.ru' ? 'vk.ru' : 'vk.com'); };
                document.body.appendChild(b);
            }
            setTimeout(function() {
                submitWebToken(host.slice(-3) === '.ru' ? 'vk.ru' : 'vk.com');
            }, 1200);
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', run);
    } else {
        run();
    }
    window.addEventListener('load', run);
    setTimeout(run, 800);
    setTimeout(run, 2000);
})();
`

// vkLoginBridgeShimJS exposes the two entry points on WKWebView, where native
// bindings are called through message handlers rather than go-webview2.Bind.
const vkLoginBridgeShimJS = `
window.wdttVkToken = function(token) {
    window.webkit.messageHandlers.wdttVkToken.postMessage(String(token));
};
window.wdttVkError = function(err) {
    window.webkit.messageHandlers.wdttVkError.postMessage(String(err));
};
`
