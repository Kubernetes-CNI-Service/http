"""HTTP routes scoped to the site Fabric workspace."""
import json
import re

from .design import import_plan, lld_bytes, merge_lld, normalise_plan
from .fields import schema
from .planning import allocate_missing, apply_changes, plan_diff
from .site_templates import from_template, update_plan
from .store import SiteError


PREFIX = '/api/site-network/'
SITE = re.compile(r'sites/([a-f0-9]{32})(?:/revisions(?:/([0-9]{1,10})(?:/(validate|lld.xlsx|customer-lld.xlsx))?)?)?')
JOB = re.compile(r'jobs/([a-f0-9]{32})(?:/(report|download|generate))?')


def job_store(app, job_id):
    # Older site jobs in the original data directory remain downloadable.
    with app.site_jobs.lock:
        return app.site_jobs if job_id in app.site_jobs.jobs else app.jobs


def site_post(app, path, payload):
    route = path[len(PREFIX):]
    if not isinstance(payload, dict):
        raise ValueError('请求必须为 JSON 对象。')
    if route == 'templates' and set(payload) == {'name','site_id','revision'}:
        site = app.sites.get(payload['site_id'], payload['revision'])
        return 201, app.sites.save_template(payload['name'], site['plan'])
    if route == 'preview':
        return 200, preview(app, payload)
    if route == 'validate':
        return 202, app.site_jobs.validate_site(payload)
    if route == 'import':
        data = dict(payload)
        site_id = data.pop('site_id', None)
        draft = data.pop('draft', None)
        base_revision = data.pop('base_revision', None)
        current = app.sites.get(site_id) if site_id else None
        result = import_plan(data)
        origin = result['origin']
        if origin and not (current and origin.get('site_id') == current['id'] and
                           origin.get('revision') == current['revision']):
            raise SiteError(409, '请在原站点的当前版本导入此 LLD。')
        if current is not None:
            supplied = result['plan']
            baseline = current['plan']
            active = baseline
            if draft is not None:
                if current['revision'] != base_revision:
                    raise SiteError(409, '站点已有更新，请重新打开后再保存。')
                active = normalise_plan(draft)
            if origin:
                result['plan'] = merge_lld(active, supplied, baseline)
            for key, option in (('group_contract','group_contract'), ('settings','settings')):
                if not data.get(option):
                    result['plan'][key] = active[key]
                elif origin:
                    result['plan'][key] = supplied[key]
            result['diff'] = plan_diff(active, result['plan'])
            result['base_revision'] = current['revision']
        return 200, result
    if route == 'sites' and 'name' in payload and len(payload) <= 2:
        if set(payload) <= {'name', 'plan'}:
            return 201, app.sites.save(payload['name'], payload.get('plan'))
        if 'template_id' in payload:
            template = app.sites.template(payload['template_id'])
            return 201, app.sites.save(payload['name'], from_template(template))
        if 'copy_site_id' in payload:
            return 201, app.sites.save(payload['name'], app.sites.get(payload['copy_site_id'])['plan'])
    match = SITE.fullmatch(route)
    if match:
        site_id, revision, action = match.groups()
        if action == 'validate' and not payload:
            return 202, app.site_jobs.validate_site_revision(app.sites.get(site_id, int(revision)))
        if route.endswith('/revisions') and set(payload) == {'name','plan','base_revision'}:
            return 201, app.sites.save(payload['name'], payload['plan'], site_id, payload['base_revision'])
    match = JOB.fullmatch(route)
    if match and match.group(2) == 'generate' and not payload:
        job_id = match.group(1)
        return 202, app.site_jobs.generate_site(job_id, source=job_store(app, job_id))
    raise SiteError(404, '站点接口不存在。')


def preview(app, payload):
    plan = normalise_plan(payload.get('plan'))
    mode = payload.get('mode')
    skipped = []
    if mode == 'cells':
        updated = apply_changes(plan, payload.get('changes'))
    elif mode == 'allocate':
        updated = allocate_missing(plan, payload.get('field'), payload.get('selection'))
    elif mode == 'template':
        chosen = app.sites.template(payload.get('template_id'))
        bound = plan.get('planning', {}).get('template')
        if not bound or bound['id'] != chosen['id']:
            raise ValueError('只能升级当前站点已固定的模板。')
        previous = app.sites.template(bound['id'], bound['revision'])
        updated, skipped = update_plan(plan, chosen, previous)
    else:
        raise ValueError('预览类型不正确。')
    return {'plan': normalise_plan(updated), 'diff': plan_diff(plan, updated), 'skipped': skipped}


def site_get(handler, app, path, query):
    route = path[len(PREFIX):]
    if route == 'schema':
        return handler._json(200, schema())
    if route == 'templates':
        return handler._json(200, app.sites.templates())
    if route == 'sites':
        items = app.sites.list(include_counts=True)
        states = {}
        for job in sorted(app.site_jobs.list(kind='site-network'), key=lambda j: j['created_at'], reverse=True):
            if job['operation'] == 'validate':
                states.setdefault((job.get('site_id'), job.get('site_revision')), job['status'])
        for item in items:
            item['validation_status'] = states.get((item['id'], item['revision']))
        return handler._json(200, items)
    if route == 'jobs':
        site_id = query.get('site_id', [None])[0]
        jobs = app.site_jobs.list(kind='site-network') + app.jobs.list(kind='site-network')
        if site_id is not None:
            scope = None if site_id == 'legacy' else site_id
            jobs = [job for job in jobs if job.get('site_id') == scope]
        return handler._json(200, sorted(jobs, key=lambda job: job['created_at'], reverse=True))
    match = SITE.fullmatch(route)
    if match and match.group(3) != 'validate':
        site_id, revision, action = match.groups()
        if route.endswith('/revisions'):
            return handler._json(200, app.sites.revisions(site_id))
        design = app.sites.get(site_id, int(revision) if revision else None)
        if not action and 'compare' in query:
            base = app.sites.get(site_id, int(query['compare'][0]))
            diff = plan_diff(base['plan'], design['plan'])
            if base['name'] != design['name']:
                diff['changes'].insert(0, dict(sheet='站点设置', row='', field='站点名称',
                                              before=base['name'], after=design['name'], kind='edit'))
                diff['total'] += 1
            return handler._json(200, diff)
        if action:
            customer = action == 'customer-lld.xlsx'
            body = lld_bytes(design, customer)
            suffix = 'Customer-LLD' if customer else 'LLD'
            filename = f'{design["name"]}_v{design["revision"]}_{suffix}.xlsx'
            handler.send_response(200)
            handler.send_header('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
            handler.send_header('Content-Disposition', f'attachment; filename="{filename}"')
            handler.send_header('Content-Length', str(len(body)))
            handler.send_header('Cache-Control', 'no-store')
            handler.send_header('X-Content-Type-Options', 'nosniff')
            handler.end_headers()
            return handler.wfile.write(body)
        return handler._json(200, design)
    match = JOB.fullmatch(route)
    if match and match.group(2) != 'generate':
        job_id, action = match.groups()
        store = job_store(app, job_id)
        with store.use(job_id, kind='site-network') as job:
            directory = store.root / job_id
            if action == 'report':
                if job['status'] not in ('succeeded', 'failed'):
                    raise SiteError(409, '任务仍在处理。')
                report = directory / 'site-report.json'
                if not report.is_file():
                    raise SiteError(404, '此任务没有校验报告。')
                return handler._json(200, json.loads(report.read_text(encoding='utf-8')))
            if action == 'download':
                if job['operation'] != 'generate' or job['status'] != 'succeeded':
                    raise SiteError(409, '请先完成站点配置生成。')
                revision = job.get('site_revision')
                suffix = f'v{revision}_control' if revision else f'{job_id[:8]}_site-network'
                return handler._file(directory / 'configurations.zip', download=True,
                                     download_name=f'{job["site"]}_{suffix}.zip')
            return handler._json(200, job)
    raise SiteError(404, '站点接口不存在。')
