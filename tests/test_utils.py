"""
Test suite for CyberSecGPT utilities.
"""

import unittest
import sys
from pathlib import Path

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.utils import SecurityUtils


class TestSecurityUtils(unittest.TestCase):
    """Test cases for SecurityUtils."""
    
    def test_extract_iocs(self):
        """Test IOC extraction."""
        text = """Malware communicates with 192.168.1.100 and downloads from 
        http://malicious.example.com/payload.exe. Hash: a1b2c3d4e5f6789012345678901234567890abcdef"""
        
        iocs = SecurityUtils.extract_indicators_of_compromise(text)
        
        self.assertIn("192.168.1.100", iocs["ip_addresses"])
        self.assertIn("http://malicious.example.com/payload.exe", iocs["urls"])
        self.assertTrue(any("a1b2c3d4e5f6789012345678901234567890abcdef" in hash_entry 
                           for hash_entry in iocs["file_hashes"]))
    
    def test_validate_ip_address(self):
        """Test IP address validation."""
        # Valid IPv4
        result = SecurityUtils.validate_ip_address("192.168.1.1")
        self.assertTrue(result["valid"])
        self.assertEqual(result["version"], 4)
        self.assertTrue(result["is_private"])
        
        # Invalid IP
        result = SecurityUtils.validate_ip_address("999.999.999.999")
        self.assertFalse(result["valid"])
    
    def test_analyze_url(self):
        """Test URL analysis."""
        # HTTP URL (insecure)
        result = SecurityUtils.analyze_url("http://example.com/test")
        self.assertTrue(result["valid"])
        self.assertEqual(result["scheme"], "http")
        self.assertIn("Unencrypted connection", result["suspicious_indicators"])
        
        # HTTPS URL (secure)
        result = SecurityUtils.analyze_url("https://example.com/test")
        self.assertTrue(result["valid"])
        self.assertEqual(result["scheme"], "https")
    
    def test_assess_password_strength(self):
        """Test password strength assessment."""
        # Weak password
        weak_result = SecurityUtils.assess_password_strength("password")
        self.assertIn("Weak", weak_result["strength"])
        self.assertGreater(len(weak_result["issues"]), 0)
        
        # Strong password
        strong_result = SecurityUtils.assess_password_strength("MySecureP@ssw0rd2023!")
        self.assertIn("Strong", strong_result["strength"])
        self.assertGreater(strong_result["score"], 5)
    
    def test_classify_attack_type(self):
        """Test attack type classification."""
        # SQL Injection
        result = SecurityUtils.classify_attack_type("SQL injection attack on database")
        self.assertEqual(result["primary_type"], "injection")
        self.assertIn("injection", result["all_matches"])
        
        # Phishing
        result = SecurityUtils.classify_attack_type("Phishing email targeting employees")
        self.assertEqual(result["primary_type"], "phishing")
        self.assertIn("phishing", result["all_matches"])
    
    def test_generate_security_report(self):
        """Test security report generation."""
        mock_analyses = [
            {"severity": "high", "threat_type": "malware"},
            {"severity": "critical", "incident_type": "data_breach"},
            {"severity": "medium", "recommendations": ["patch system"]}
        ]
        
        report = SecurityUtils.generate_security_report(mock_analyses)
        
        self.assertEqual(report["total_analyses"], 3)
        self.assertEqual(report["summary"]["high_issues"], 1)
        self.assertEqual(report["summary"]["critical_issues"], 1)
        self.assertGreater(report["risk_score"], 0)


if __name__ == "__main__":
    unittest.main()
