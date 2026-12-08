"""Create independent expected browser outcomes with the Python application.

Usage: python generate-parity.py PROJECT OUTPUT [--recordings PRIVATE_KIT]
The default corpus contains synthetic data. --recordings adds locally supplied
fixtures for a private verification run.
"""
import argparse
import copy
import importlib
import json
from pathlib import Path
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('project', type=Path)
parser.add_argument('output', type=Path)
parser.add_argument('--recordings', type=Path)
args = parser.parse_args()
sys.path.insert(0, str(args.project.resolve()))
device = importlib.import_module('device_discovery')
snapshot = importlib.import_module('replay_snapshot')
checks = []

def add(kind, name, *values):
    functions = {'job': device.replay_job, 'text': device.explain_version,
                 'transcript': device.replay_transcript, 'snapshot': snapshot.replay_snapshot}
    try:
        result = functions[kind](*values)
    except (ValueError, TypeError):
        result = {'error': True}
    checks.append({'kind': kind, 'name': name, 'args': values, 'expected': result})

job_paths = list((args.project/'examples').glob('*.json')) + list((args.project/'examples/jobs').glob('*.json'))
if args.recordings:
    job_paths += list((args.recordings/'fixtures').glob('*.json'))
for path in job_paths:
    job = json.loads(path.read_text())
    if 'logged_in' in job:
        add('job', path.name, job)
        if job.get('reply_lines'):
            add('text', path.name + ' reply', '\n'.join(row['text'] for row in job['reply_lines']))

iso = 'Cisco IOS Software, Linux Software (I86BI_LINUX-ADVENTERPRISEK9-M), Version 15.4(3)M'
asa = 'Cisco Adaptive Security Appliance Software Version 9.12(4)7\nHardware: ASAv, 2048 MB\nModel Id: ASAv30'
base = {'id': 'demo-edge', 'target':'192.0.2.1', 'origin':'seed', 'command':'show version', 'job_status':'ok', 'logged_in':True, 'reply_lines':[{'line':3,'text':iso}]}
for text in ['', 'unrecognized', iso, asa, iso+'\n'+asa, asa+'\n'+iso, iso+'\nHardware: ASAv',
             asa.replace('ASAv,', 'ASA5506,'), asa+'\nHardware: ASAv50', asa.replace('ASAv30','ASA5506'),
             '\n'.join(reversed(asa.splitlines())), asa+'\nModel Id: ASAv20', asa.split('\n')[0],
             asa+'\nDevice Manager Version 8.1(1)', iso+'\n'+iso.replace('15.4(3)M','15.2(1)T'),
             'Cisco IOS XE Software, Version 17.9.1', 'NXOS: version 9.3(7)',
             'Cisco Secure Firewall Threat Defense Version 7.0', 'FTD version 7.2', 'IOS XR Software',
             'Hardware: ASAv\nModel Id: ASAv10', iso.lower(), '\n\n'+asa+'\r\n',
             'Cisco IOS Software, C800 Software (C800-UNIVERSALK9-M), Version 15.9(3)M6']:
    add('text', text[:50] or 'empty reply', text)
for changes in [{'logged_in':False},{'logged_in':None},{'logged_in':'true'}, {'job_status':'error'},
                {'job_status':''},{'job_status':2},{'command':None},{'command':'show clock'},
                {'command':'demo# ShOw  VeRsIoN'},{'prompt':'other#','command':'demo# show version'},
                {'provenance':None},{'provenance':{'session':[]}}, {'reply_lines':None},
                {'reply_lines':[{}]}, {'reply_lines':[{'line':True,'text':iso}]},
                {'reply_lines':[{'line':1,'text':iso+'\n'}]}, {'reply_lines':[{'line':3,'text':iso},{'line':2,'text':'x'}]},
                {'expected':{'vendor':'wrong'}}, {'reply_lines':[{'line':1,'text':'demo# show version'}, {'line':2,'text':iso}, {'line':3,'text':'demo# next'}, {'line':4,'text':asa}]},
                {'provenance':{'session':{'command_line':-1}}}, {'provenance':{'session':{'command_line':True}}},
                {'provenance':{'session':{'command_line':3,'command_line_text':'demo# show version'}}}]:
    add('job', str(changes)[:80], {**base, **changes})
for value in [None, [], 3, 'job']:
    add('job', 'non-object '+str(value), value)
for changes, lines in [({},'demo# show version\n'+iso+'\ndemo# next\n'+asa),
                        ({},'Trying SSH connect to 192.0.2.1:22\ndemo#\x07show version\n'+iso),
                        ({},'Trying SSH connect to 192.0.2.2:22\ndemo# show version\n'+iso),
                        ({'prompt':'other#'},'demo# show version\n'+iso),
                        ({},'show version\n'+iso), ({},'demo# show version\ndemo# next'),
                        ({},['demo# show version', iso, 7]), ({},[]), ({}, {'text':iso}),
                        ({},'demo# show version\n\x00'+iso), ({'logged_in':False},None),
                        ({'job_status':'error'},None), ({'prompt':3},''),
                        ({'target':'2001:DB8::1'},'Trying SSH connect to [2001:db8:0:0:0:0:0:1]:22\ndemo# show version\n'+iso),
                        ({},'demo# show version\n'+iso+'\nTrying SSH connect to 192.0.2.2:22\n'+asa)]:
    add('transcript', 'terminal '+str(changes), {**base, **changes}, lines)

scenario, jobs = snapshot.load_snapshot(args.project/'examples/branch-office.json')
add('snapshot', 'branch office', scenario, jobs)
cyclic=copy.deepcopy(scenario)
cyclic['seeds'] *= 2
cyclic['neighbor_advertisements'] += [
    {'observer':'192.0.2.2','address':'192.0.2.1','protocol':'cdp'},
    {'observer':'192.0.2.1','address':'','protocol':'lldp'},
    {'observer':'','address':'192.0.2.5','protocol':'lldp'}]
add('snapshot', 'duplicates, cycle and invalid admissions', cyclic, jobs)
for address in ['2001:DB8:0:0:0:0:0:1','::ffff:192.0.2.1','fe80::1%eth0','0.0.0.0','192.00.2.1','::','::ffff:0:192.0.2.1','2001:db8:0:1:0:0:0:2']:
    from ipaddress import ip_address
    try: canonical=str(ip_address(address))
    except ValueError: canonical=address
    add('snapshot', address, {'seeds':[{'address':address}]}, {canonical:{**base,'target':address}} if canonical==address or ':' in address else {})
if args.recordings:
    scenario,jobs=snapshot.load_snapshot(args.recordings/'scheduler.json')
    add('snapshot','recorded selected jobs',scenario,jobs)
args.output.write_text(json.dumps(checks,indent=2)+'\n')
print(f'Wrote {len(checks)} Python reference outcomes to {args.output}')
