"""Findings from nmap's industrial, medical and exposure scripts (cveFeed.exposure_scripts): each needs the script's own answer, never the open port."""
from django.test import SimpleTestCase

from cveFeed import exposure_scripts as ex

S7 = ('\n  Module: 6ES7 315-2AG10-0AB0\n  Basic Hardware: 6ES7 315-2AG10-0AB0\n  Version: 2.6.9\n  System Name: SIMATIC 300(1)\n'
      '  Module Type: CPU 315-2 DP\n  Serial Number: S C-X4U421302009')
MODBUS = '\n  sid 0x64:\n    Slave ID data: \\xFA\\xFFPM710PowerMeter\n    Device identification: Schneider Electric PM710 v03.110'
MODBUS_ERROR = '\n  sid 0x01:\n    error: GATEWAY TARGET DEVICE FAILED TO RESPONSE'
DICOM = '\n  dicom: DICOM Service Provider discovered!\n  config: Called AET check enabled'
VNC_NONE = '\n  Protocol version: 3.8\n  Security types: \n    None (1)'
VNC_PASSWORD = '\n  Protocol version: 3.8\n  Security types: \n    VNC Authentication (2)'
NFS = '\n  /home/storage/backup 10.46.200.0/255.255.255.0\n  /home *'
RMI = '\n  jmxrmi\n    javax.management.remote.rmi.RMIServerImpl_Stub\n    @127.0.1.1:40353'
LDAP = '\n    currentTime: 20100112092616.0Z\n    namingContexts: DC=cqure,DC=net\n    defaultNamingContext: DC=cqure,DC=net'
REALVNC = '\n  VULNERABLE:\n  RealVNC 4.1.0 - 4.1.1 Authentication Bypass\n    State: VULNERABLE\n    IDs:  CVE:CVE-2006-2369'


def checks(scripts):
    return {p.check: p for p in ex.proofs(scripts, 502)}


class ExposureScriptTests(SimpleTestCase):
    def test_an_industrial_controller_that_answered_with_its_identity_is_critical(self):
        found = checks({'s7-info': S7, 'modbus-discover': MODBUS})
        self.assertEqual(set(found), {'s7-info', 'modbus-discover'})
        self.assertEqual(found['s7-info'].severity, ex.CRITICAL)
        self.assertIn('Module: 6ES7 315-2AG10-0AB0', found['s7-info'].lines)
        self.assertIn('Device identification: Schneider Electric PM710 v03.110', found['modbus-discover'].lines)
        self.assertIn('port 502', found['s7-info'].description)

    def test_an_error_or_an_empty_answer_proves_nothing(self):
        self.assertEqual(checks({'modbus-discover': MODBUS_ERROR, 's7-info': '', 'enip-info': None}), {})
        self.assertEqual(checks({}), {})
        self.assertEqual(checks(None), {})

    def test_medical_remote_control_and_data_exposures(self):
        found = checks({'dicom-ping': DICOM, 'vnc-info': VNC_NONE, 'x11-access': 'X server access is granted', 'nfs-showmount': NFS,
                        'rmi-dumpregistry': RMI, 'ldap-rootdse': LDAP, 'realvnc-auth-bypass': REALVNC})
        self.assertEqual(set(found), {'dicom-exposed', 'vnc-no-auth', 'x11-access', 'nfs-showmount', 'rmi-dumpregistry', 'ldap-rootdse',
                                      'realvnc-auth-bypass'})
        self.assertEqual({k: found[k].severity for k in found},
                         {'dicom-exposed': 4, 'vnc-no-auth': 4, 'x11-access': 4, 'realvnc-auth-bypass': 4, 'nfs-showmount': 3, 'rmi-dumpregistry': 3,
                          'ldap-rootdse': 1})
        self.assertEqual(found['nfs-showmount'].lines, ['/home/storage/backup 10.46.200.0/255.255.255.0', '/home *'])
        self.assertEqual(found['ldap-rootdse'].lines, ['namingContexts: DC=cqure,DC=net', 'defaultNamingContext: DC=cqure,DC=net'])

    def test_a_vnc_that_asks_for_a_password_and_an_x_server_that_refuses_are_not_findings(self):
        self.assertEqual(checks({'vnc-info': VNC_PASSWORD, 'x11-access': 'X server access is denied', 'realvnc-auth-bypass': 'NOT VULNERABLE'}), {})

    def test_evidence_is_bounded(self):
        long = '\n'.join(f'  /export{i} *' for i in range(100))
        proof = checks({'nfs-showmount': long})['nfs-showmount']
        self.assertEqual(len(proof.lines), ex.MAX_EVIDENCE_LINES)
        self.assertTrue(all(len(line) <= ex.LINE_LEN for line in proof.lines))
