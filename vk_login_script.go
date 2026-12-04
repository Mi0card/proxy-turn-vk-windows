package main

// vkLoginJS runs in every document of the VK login WebView.
//
// Primary path: after login at m.vk.ru the cookie covers login.vk.ru; we POST
// the web_token form there and read access_token from the JSON response.
// Fallback: if VK answers unauthorized (or the cookie domain differs), we use
// VK's OAuth implicit flow and read access_token from the redirect fragment.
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

    function parseFormBody(text) {
        text = (text || '').trim();
        if (text.charAt(0) !== '{') return false;
        try {
            var j = JSON.parse(text);
            var t = j && j.data && j.data.access_token;
            if (t) { sendToken(t); return true; }
        } catch (e) {}
        return false;
    }

    function parseWebToken() {
        if (parseFormBody(document.body && document.body.innerText)) return true;
        return false;
    }

    function parseOAuthFragment() {
        var hash = (location.hash || '').replace(/^#/, '');
        if (!hash) return false;
        var params = {};
        hash.split('&').forEach(function(pair) {
            var i = pair.indexOf('=');
            if (i < 0) return;
            params[decodeURIComponent(pair.slice(0, i))] = decodeURIComponent(pair.slice(i + 1));
        });
        if (params.access_token) {
            sendToken(params.access_token);
            return true;
        }
        if (params.error) {
            sendError('VK OAuth: ' + (params.error_description || params.error));
            return true;
        }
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

    function startOAuth() {
        // Guard against a reload loop if VK keeps returning unauthorized.
        try {
            if (sessionStorage.getItem('__wdtt_vk_oauth_started') === '1') {
                sendError('VK web_token: unauthorized');
                return;
            }
            sessionStorage.setItem('__wdtt_vk_oauth_started', '1');
        } catch (e) {}
        var redirect = encodeURIComponent('https://oauth.vk.com/blank.html');
        location.href = 'https://oauth.vk.com/authorize?client_id=6287487' +
            '&display=mobile&redirect_uri=' + redirect +
            '&response_type=token&scope=messages&state=wdtt&v=5.199';
    }

    function run() {
        // OAuth redirect page: https://oauth.vk.com/blank.html#access_token=...
        if (parseOAuthFragment()) return;

        var host = (location.hostname || '').toLowerCase();
        if (host === 'oauth.vk.com' || host === 'oauth.vk.ru') {
            // Authorization form is on screen; the redirect fragment is parsed
            // by the next document.
            return;
        }
        if (host === 'login.vk.com' || host === 'login.vk.ru') {
            if (parseWebToken()) return;
            var body = ((document.body && document.body.innerText) || '').trim();
            if (body.charAt(0) === '{') {
                // {"type":"error","error_info":"unauthorized"}: the session
                // cookie is not valid for this domain. Try OAuth instead of
                // navigating back to /login (which caused the reload loop).
                startOAuth();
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
