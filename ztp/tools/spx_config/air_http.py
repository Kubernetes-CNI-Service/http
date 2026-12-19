"""Small HTTP controller shared by the AIR and account views."""
import os
import re

from .web_identity import AccessError


def auth_route(handler, path, payload, user):
    app = handler.app_context
    store = app.identities
    if payload is None:
        if path == '/api/auth/state':
            return dict(user=user, setup_required=not store.has_users(), required=app.auth_required)
        if path == '/api/auth/users':
            if not user or not user['admin']:
                raise AccessError(403, '只有管理员可以查看账号。')
            with store.db() as db:
                return [dict(r) for r in db.execute('SELECT id,username,admin FROM users ORDER BY username')]
    else:
        if not isinstance(payload, dict):
            raise AccessError(400, '认证请求必须为 JSON 对象。')
        if path in ('/api/auth/setup', '/api/auth/users'):
            if set(payload) - {'username', 'password', 'setup_token'}:
                raise AccessError(400, '账号参数不正确。')
            if path == '/api/auth/setup' and store.has_users():
                raise AccessError(409, '管理员已经创建，请登录。')
            return store.create_user(payload.get('username'), payload.get('password'), actor=user,
                                     setup_token=payload.get('setup_token'))
        if path == '/api/auth/login':
            if set(payload) != {'username', 'password'}:
                raise AccessError(400, '请输入用户名和密码。')
            user, token = store.login(payload['username'], payload['password'], handler.client_address[0])
            handler.response_cookie = session_cookie(token, store.SESSION_SECONDS)
            return dict(user=user)
        if path == '/api/auth/logout':
            store.logout(handler.headers.get('Cookie'))
            handler.response_cookie = session_cookie('', 0)
            return dict(logged_out=True)
        if path == '/api/auth/password':
            if not user:
                raise AccessError(401, '请先登录。')
            if set(payload) != {'old_password', 'new_password'}:
                raise AccessError(400, '请输入当前密码和新密码。')
            store.change_password(user, payload['old_password'], payload['new_password'])
            handler.response_cookie = session_cookie('', 0)
            return dict(changed=True)
    raise AccessError(404, '认证接口不存在。')


def session_cookie(token, age):
    secure = '; Secure' if os.environ.get('SPX_COOKIE_SECURE', '').lower() in ('1', 'true') else ''
    return f'spx_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}'


def air_route(app, path, payload, user, query, delete=False):
    if not user:
        raise AccessError(401, '请先登录以使用 AIR。')
    store, service = app.identities, app.air
    if path == '/api/air/profiles':
        if delete:
            raise AccessError(405, '请选择一个 Profile。')
        return store.profiles(user) if payload is None else store.save_profile(user, payload)
    match = re.fullmatch(r'/api/air/profiles/([a-f0-9]{32})(/test)?', path)
    if match:
        profile_id, test = match.groups()
        if delete:
            if test:
                raise AccessError(405, '不支持此操作。')
            return service.delete_profile(user, profile_id)
        if test:
            if payload != {}:
                raise AccessError(400, '测试连接不接受额外参数。')
            return service.test_profile(user, profile_id)
        return store.profile(user, profile_id) if payload is None else store.save_profile(user, payload, profile_id)
    match = re.fullmatch(r'/api/air/simulations/([a-fA-F0-9-]{32,36})(/delete|/action)?',path)
    if match:
        simulation_id,remove=match.groups()
        if remove=='/action' and payload is not None and not delete:
            return service.control_remote(user,simulation_id,payload)
        if remove=='/delete' and payload is not None and not delete:
            return service.delete_remote(user,simulation_id,payload)
        if not remove and payload is None and not delete:
            return service.remote_detail(user,query.get('profile_id',[''])[0],simulation_id)
        raise AccessError(405,'不支持此操作。')
    if path=='/api/air/shells' and payload is not None and not delete:
        return service.open_shell(user,payload)
    match = re.fullmatch(r'/api/air/shells/([a-f0-9]{32})',path)
    if match:
        if delete:
            return service.shells.close_session(user,match.group(1))
        if payload is not None:
            return service.shells.exchange(user,match.group(1),payload)
        raise AccessError(405,'不支持此操作。')
    match = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})', path)
    if delete and match:
        return service.delete_plan(user, match.group(1))
    if delete:
        raise AccessError(405, '不支持此删除操作。')
    if path == '/api/air/control-sources' and payload is None:
        return service.control_sources()
    if path == '/api/air/catalog' and payload is None:
        return service.source_catalog(query.get('job_id', [''])[0])
    if path == '/api/air/simulations' and payload is None:
        return service.remote_simulations(user, query.get('profile_id', [''])[0])
    if path == '/api/air/labs/preview' and payload is not None:
        return service.prepare(user, payload, preview=True)
    if path == '/api/air/labs':
        return service.list(user, summary=query.get("summary")==["1"]) if payload is None else service.prepare(user, payload)
    match = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})/input', path)
    if match and payload is None:
        return service.plan_input(user,match.group(1))
    match = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})/verifications', path)
    if match and payload is None:
        return service.verification_history(user, match.group(1))
    match = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})/verifications/([a-f0-9]{32})/report', path)
    if match and payload is None:
        return service.verification_report(user, *match.groups(),
            attempt=query.get('attempt',[None])[0], node=query.get('node',[None])[0])
    match = re.fullmatch(r'/api/air/labs/([a-f0-9]{32})(/action)?', path)
    if match:
        task_id, action = match.groups()
        if action:
            if payload is None:
                raise AccessError(405, '操作需要 POST。')
            return service.action(user, task_id, payload)
        if payload is not None:
            raise AccessError(405, '不支持此操作。')
        return service.get(user, task_id)
    raise AccessError(404, 'AIR 接口不存在。')
