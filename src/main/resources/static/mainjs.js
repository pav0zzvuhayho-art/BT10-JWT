const $ = id => document.getElementById(id);
const show = error => $('message').textContent = error.message;
async function api(url, data, token) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (data) headers['Content-Type'] = 'application/json';
  const res = await fetch(url, {method: data ? 'POST' : 'GET', headers, body: JSON.stringify(data)});
  if (!res.ok) {
    const messages = {400:'Kiểm tra lại thông tin đã nhập.',401:'Sai thông tin hoặc phiên đã hết hạn.',403:'Tài khoản bị khóa.',409:'Email này đã được đăng ký.'};
    throw Object.assign(new Error(messages[res.status] || 'Không thể xử lý yêu cầu.'), {status:res.status});
  }
  if (res.status !== 204) return res.json();
}
if ($('login')) {
  const form = $('login');
  let signup = false;
  $('toggle').onclick = () => {
    signup = !signup;
    $('name').hidden = !signup;
    form.elements.fullName.required = signup;
    form.elements.password.autocomplete = signup ? 'new-password' : 'current-password';
    $('submit').textContent = document.querySelector('h1').textContent = signup ? 'Đăng ký' : 'Đăng nhập';
    $('toggle').textContent = signup ? 'Quay lại đăng nhập' : 'Chưa có tài khoản? Đăng ký';
    $('message').textContent = '';
  };
  form.onsubmit = async event => {
    event.preventDefault();
    $('submit').disabled = true;
    try {
      const {fullName,email,password} = Object.fromEntries(new FormData(form));
      if (signup) await api('/auth/signup',{fullName,email,password});
      const pair = await api('/auth/login',{email,password});
      sessionStorage.setItem('pair',JSON.stringify(pair));
      location.replace('/user/profile');
    } catch (e) { show(e); }
    finally { $('submit').disabled = false; }
  };
} else {
  let pair = JSON.parse(sessionStorage.getItem('pair'));
  const exit = () => { sessionStorage.removeItem('pair'); location.replace('/login'); };
  let timer;
  async function renew() {
    clearTimeout(timer);
    $('renew').disabled = $('logout').disabled = true;
    try {
      pair = await api('/auth/refresh',{refreshToken:pair.refreshToken});
      sessionStorage.setItem('pair',JSON.stringify(pair));
      await render(false);
      $('message').textContent = 'Đã cấp token mới và thu hồi cặp cũ.';
    } catch (e) { if ([401,403].includes(e.status)) exit(); else show(e); }
    finally { $('renew').disabled = $('logout').disabled = false; }
  }
  async function render(retry) {
    try {
      const me = await api('/users/me',undefined,pair.token);
      $('fullName').textContent = me.fullName;
      $('email').textContent = me.email;
      const exp = JSON.parse(atob(pair.token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/'))).exp * 1000;
      $('expires').textContent = 'Hết hạn lúc ' + new Date(exp).toLocaleTimeString('vi-VN');
      timer = setTimeout(renew, Math.max(1000,exp-Date.now()-30000));
      const users = await api('/users',undefined,pair.token);
      document.querySelector('ul').replaceChildren(...users.map(u => {
        const li = document.createElement('li');
        li.textContent = u.fullName + ' · ' + u.email;
        return li;
      }));
    } catch(e) { if (retry && e.status === 401) return renew(); throw e; }
  }
  $('renew').onclick = renew;
  $('logout').onclick = async () => {
    clearTimeout(timer);
    try { await api('/auth/revoke',{refreshToken:pair.refreshToken}); exit(); }
    catch(e) { if(e.status === 401) exit(); else show(e); }
  };
  if (pair) render(true).catch(show); else exit();
}
