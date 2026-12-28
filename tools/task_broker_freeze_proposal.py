"""Trusted scheduler freezes one broker-proven proposal; it never edits main rules."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
from urllib.request import HTTPSHandler, Request, build_opener
from urllib.parse import urlsplit
import forge_adapter
from github_queue_coordinator import NoRedirect

MAX_STATUS_BYTES = 8 * 1024 * 1024


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('url','cert','key','ca','manifest'):parser.add_argument('--'+key,required=True)
    parser.add_argument('--gh',default='gh')
    args=parser.parse_args()
    try:
        raw=sys.stdin.buffer.read(65537)
        if len(raw)>65536:raise ValueError('receipt too large')
        receipt=json.loads(raw);config=json.loads(Path(args.manifest).read_text())
        origin=urlsplit(args.url)
        if (origin.scheme!='https' or not origin.hostname or origin.username is not None
                or origin.path or origin.query or origin.fragment):
            raise ValueError('expected HTTPS origin')
        if (receipt['author']!=config['broker_author']
                or not re.fullmatch(r'agents/broker/attempt/[0-9a-f]{32}',receipt['branch'])
                or not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+',config['repo'])):
            raise ValueError('invalid broker receipt')
        context=ssl.create_default_context(cafile=args.ca);context.load_cert_chain(args.cert,args.key)
        opener=build_opener(NoRedirect(),HTTPSHandler(context=context))
        with opener.open(Request(args.url+'/status'),timeout=20) as response:
            status_raw = response.read(MAX_STATUS_BYTES + 1)
            if len(status_raw) > MAX_STATUS_BYTES:
                raise ValueError('status response too large')
            status = json.loads(status_raw)
        if not any(p['phase']=='published' and p['receipt']==receipt for p in status['publications']):
            raise ValueError('receipt not proven by the authenticated broker')
        api_url=forge_adapter.validate_github_api_url(config.get('api_base_url','https://api.github.com'))
        parsed_api=urlsplit(api_url)
        if parsed_api.port not in (None, 443):
            raise ValueError('--gh does not preserve non-default GHES ports')
        gh_host='github.com' if parsed_api.hostname=='api.github.com' else parsed_api.hostname
        def gh(path,payload=None):
            command=[args.gh,'api','--hostname',gh_host,path]
            if payload is not None:command+=['-X','PUT','--input','-']
            result=subprocess.run(command,input=None if payload is None else json.dumps(payload).encode(),capture_output=True,timeout=30)
            if result.returncode:raise RuntimeError('GitHub freeze policy request failed')
            return json.loads(result.stdout)
        repo=config['repo'];pr=gh(f"repos/{repo}/pulls/{receipt['number']}")
        target_branch=config.get('target_branch','main')
        head_repo = ((pr.get('head') or {}).get('repo') or {}).get('full_name')
        if (pr['head']['sha']!=receipt['head'] or pr['head']['ref']!=receipt['branch']
                or head_repo!=repo
                or pr['user']['login']!=config['broker_author'] or pr['base']['ref']!=target_branch
                or pr['base']['repo']['full_name']!=repo or pr['state']!='open' or pr['merged']):
            raise ValueError('proposal identity differs')
        ref='refs/heads/'+receipt['branch']
        lock_name = f"lit-freeze-{re.sub(r'[^A-Za-z0-9_.-]', '_', repo)}-{config['freeze_ruleset']}.lock"
        lock_path = Path(tempfile.gettempdir()) / lock_name
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            for attempt in range(3):
                rule=gh(f"repos/{repo}/rulesets/{config['freeze_ruleset']}")
                refs=rule['conditions']['ref_name']
                if (rule['target']!='branch' or rule['enforcement']!='active' or rule.get('bypass_actors')!=[]
                        or refs['exclude'] or any('*' in r or r.startswith('~') for r in refs['include'])
                        or not {'update','deletion'}<={r['type'] for r in rule['rules']}):
                    raise ValueError('unsafe freeze policy')
                if ref in refs['include']:
                    break
                body={k:rule[k] for k in ('name','target','enforcement','conditions','rules','bypass_actors')}
                body['conditions']['ref_name']['include'].append(ref)
                gh(f"repos/{repo}/rulesets/{config['freeze_ruleset']}",body)
                verified=gh(f"repos/{repo}/rulesets/{config['freeze_ruleset']}")
                if ref in verified['conditions']['ref_name']['include']:
                    break
            else:
                raise RuntimeError('freeze ruleset update lost to concurrent modification')
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        print(json.dumps({'frozen':receipt['number'],'head':receipt['head'],'branch':receipt['branch']}))
        return 0
    except Exception as error:
        print(json.dumps({'error':'freeze_rejected','type':type(error).__name__}),file=sys.stderr)
        return 1


if __name__=='__main__':sys.exit(main())
