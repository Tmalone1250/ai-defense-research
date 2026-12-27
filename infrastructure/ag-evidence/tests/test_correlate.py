import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from collect import assignments, bounded
from correlate import correlate

SOURCE = HERE / 'fixtures'
LDAP = (SOURCE / 'ldap.tsv').read_text()
PAM = (SOURCE / 'pam.tsv').read_text()
CONTEXT = json.loads((SOURCE / 'context.json').read_text())


def bind(events, conn):
    return next(event for event in events if event['event_type']=='ldap_bind'
                and event['provenance']['connection_id']==str(conn))


class CorrelationTests(unittest.TestCase):
    def test_replay_is_deterministic_and_schema_valid(self):
        first = correlate(LDAP,PAM,CONTEXT)
        self.assertEqual(first,correlate(LDAP,PAM,CONTEXT))
        self.assertEqual(len(first),len({event['event_id'] for event in first}))
        schema = json.loads((HERE/'event.schema.json').read_text())
        for item in first:
            self.assertEqual(set(schema['required']), set(item))
            for key in ('provenance','network','directory','authentication','correlation'):
                self.assertEqual(set(schema['properties'][key]['required']),set(item[key]))

    def test_multiple_users_from_same_workstation_are_distinguished(self):
        events = correlate(LDAP,PAM,CONTEXT)
        for conn,user in ((1,'amorgan'),(2,'jellis')):
            item=bind(events,conn)
            self.assertEqual(item['directory']['authenticated_principal'],user)
            self.assertEqual(item['correlation']['status'],'supported')
            peer_id, = item['correlation']['event_ids']
            peer=next(event for event in events if event['event_id']==peer_id)
            self.assertEqual(peer['directory']['authenticated_principal'],user)
            self.assertEqual(peer['correlation']['status'],'confirmed')
        self.assertEqual(sum(event['event_type']=='pam_open_session'
                             and event['correlation']['status']=='confirmed' for event in events),2)

    def test_failed_and_service_events_do_not_imply_employee_identity(self):
        events = correlate(LDAP,PAM,CONTEXT)
        for conn in (3,9):
            item = bind(events,conn)
            self.assertEqual(item['authentication']['result_code'],49)
            self.assertIsNone(item['directory']['authenticated_principal'])
            self.assertFalse(item['correlation']['event_ids'])
        for event in events:
            if event['event_type']=='ldap_connection_open':
                self.assertIsNone(event['directory']['authenticated_principal'])
        service=bind(events,4)
        self.assertEqual(service['directory']['principal_type'],'service')
        self.assertFalse(service['correlation']['event_ids'])

    def test_dhcp_reuse_overlap_and_missing_sources(self):
        events = correlate(LDAP,PAM,CONTEXT)
        self.assertEqual(bind(events,5)['network']['endpoint'],'dhcp-device-a')
        self.assertEqual(bind(events,6)['network']['endpoint'],'dhcp-device-b')
        self.assertEqual(bind(events,7)['correlation']['status'],'ambiguous')
        self.assertEqual(bind(events,8)['correlation']['status'],'unresolved')
        self.assertIsNone(bind(events,10)['authentication']['outcome'])
        self.assertIsNone(bind(events,11)['directory']['authenticated_principal'])

    def test_failed_clock_gate_never_force_joins(self):
        context=copy.deepcopy(CONTEXT)
        context['clock']['max_pair_error_seconds']=2
        self.assertFalse(bind(correlate(LDAP,PAM,context),1)['correlation']['event_ids'])

    def test_two_suitable_pam_events_make_join_ambiguous(self):
        extra=PAM.splitlines()[0].replace('1:1','100:2')
        events=correlate(LDAP,PAM+extra+'\n',CONTEXT)
        self.assertEqual(bind(events,1)['correlation']['status'],'ambiguous')
        self.assertFalse(bind(events,1)['correlation']['event_ids'])

    def test_ldap_connection_before_window_can_support_observed_bind(self):
        from correlate import instant
        rows=LDAP.splitlines()
        rows[0]=rows[0].replace('00:00:02','00:00:01')
        text=bounded('\n'.join(rows),instant('2026-01-01T00:00:02Z'),
                     instant('2026-01-01T00:00:03Z'),7,ldap=True)
        context=copy.deepcopy(CONTEXT)
        context['event_window']={'from':'2026-01-01T00:00:02Z','until':'2026-01-01T00:00:03Z'}
        events=correlate(text,'',context)
        self.assertEqual(bind(events,1)['network']['source_ip'],'192.0.2.23')
        self.assertFalse(any(event['event_type']=='ldap_connection_open' for event in events))

    def test_dhcp_snapshots_do_not_backdate_lease(self):
        lease={'mac':'02:00:00:00:00:01','ip':'192.0.2.50','expires_at':'2026-01-01T00:00:04Z'}
        windows=list(assignments(
            {'observed_at':'2026-01-01T00:00:01Z','static_agreement':[],'dhcp_lease_snapshot':[lease]},
            {'observed_at':'2026-01-01T00:00:05Z','static_agreement':[],'dhcp_lease_snapshot':[lease]}))
        self.assertEqual(windows[0]['valid_from'],'2026-01-01T00:00:01Z')
        self.assertEqual(windows[0]['valid_until'],lease['expires_at'])

    def test_ldap_stats_filter_never_copies_search_or_result_payload(self):
        program=HERE.parent/'ag-campus-identity/phase5e/ldap-events.awk'
        prefix='693efbb1.279cf4db 0x7bc4 '
        log='\n'.join(prefix + line for line in [
            'conn=1 fd=12 ACCEPT from IP=192.0.2.1:1 (IP=0.0.0.0:636)',
            'conn=1 op=0 BIND dn="uid=amorgan,ou=People,dc=ag,dc=test" method=128',
            'conn=1 op=0 RESULT tag=97 err=49 text=sensitive-fixture',
            'conn=1 op=1 SRCH filter="userPassword=sensitive-fixture"',
            'conn=1 op=2 SRCH filter="conn=999 op=999 RESULT tag=97 err=0"',
        ])
        result=subprocess.run(['awk','-v','generation=fixture','-f',str(program)],
                              input=log,text=True,capture_output=True,check=True).stdout
        self.assertNotIn('sensitive-fixture',result)
        self.assertNotIn('999',result)
        self.assertIn('\tresult\t1\t0\t-\t49',result)


if __name__=='__main__':
    unittest.main()
