"""
Test suite for CyberSecGPT models.
"""

import unittest
import sys
from pathlib import Path

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.models import CyberSecGPTModel


class TestCyberSecGPTModel(unittest.TestCase):
    """Test cases for CyberSecGPTModel."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.model = CyberSecGPTModel()
    
    def test_model_initialization(self):
        """Test model initialization."""
        self.assertIsNotNone(self.model.model)
        self.assertIsNotNone(self.model.tokenizer)
        self.assertEqual(self.model.max_length, 512)
    
    def test_generate_response(self):
        """Test response generation."""
        prompt = "[THREAT] Test threat analysis [/THREAT]"
        response = self.model.generate_response(prompt, max_new_tokens=50)
        
        self.assertIsInstance(response, str)
        self.assertGreater(len(response), 0)
    
    def test_analyze_threat(self):
        """Test threat analysis functionality."""
        threat_description = "SQL injection attack on web application"
        analysis = self.model.analyze_threat(threat_description)
        
        self.assertIsInstance(analysis, dict)
        self.assertIn("threat_description", analysis)
        self.assertIn("analysis", analysis)
        self.assertIn("severity", analysis)
        self.assertIn("recommendations", analysis)
    
    def test_assess_vulnerability(self):
        """Test vulnerability assessment functionality."""
        vulnerability_info = "Buffer overflow in network service"
        assessment = self.model.assess_vulnerability(vulnerability_info)
        
        self.assertIsInstance(assessment, dict)
        self.assertIn("vulnerability_info", assessment)
        self.assertIn("assessment", assessment)
        self.assertIn("mitigation_steps", assessment)
    
    def test_security_tokens(self):
        """Test that security tokens are added to tokenizer."""
        security_tokens = ["[THREAT]", "[/THREAT]", "[VULN]", "[/VULN]"]
        
        for token in security_tokens:
            token_id = self.model.tokenizer.convert_tokens_to_ids(token)
            self.assertNotEqual(token_id, self.model.tokenizer.unk_token_id)


if __name__ == "__main__":
    unittest.main()
