#!/usr/bin/env python3
"""
Demo script showcasing CyberSecGPT capabilities.
"""

import sys
from pathlib import Path

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.inference import SecurityAnalyzer
from src.utils import SecurityUtils
import json

def main():
    print("🔐 Welcome to CyberSecGPT Demo!")
    print("=" * 50)
    
    # Initialize analyzer
    print("Initializing CyberSecGPT...")
    analyzer = SecurityAnalyzer()
    utils = SecurityUtils()
    print("✅ CyberSecGPT initialized successfully!\n")
    
    # Demo 1: Threat Analysis
    print("🚨 Demo 1: Threat Analysis")
    print("-" * 30)
    threat = "Ransomware detected encrypting files across network shares. Multiple workstations affected with .encrypted extension."
    analysis = analyzer.analyze_threat(threat)
    print(f"Threat: {threat}")
    print(f"Severity: {analysis['severity']}")
    print(f"Threat Vectors: {', '.join(analysis['threat_vectors'])}")
    print(f"Business Impact: {analysis['business_impact']}\n")
    
    # Demo 2: Vulnerability Assessment
    print("🔍 Demo 2: Vulnerability Assessment")
    print("-" * 35)
    vuln = "Buffer overflow in network daemon allows remote code execution with elevated privileges"
    assessment = analyzer.assess_vulnerability(vuln)
    print(f"Vulnerability: {vuln}")
    print(f"Exploitability: {assessment['exploitability']}")
    print(f"Remediation Priority: {assessment['remediation_priority']}")
    print(f"Attack Vectors: {', '.join(assessment['attack_vectors'])}\n")
    
    # Demo 3: Security Code Review
    print("💻 Demo 3: Security Code Review")
    print("-" * 32)
    code = '''
def authenticate(username, password):
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    result = database.execute(query)
    return result
'''
    review = analyzer.review_security_code(code, "python")
    print(f"Security Score: {review['security_score']}/100")
    print(f"Vulnerabilities: {', '.join(review['vulnerabilities'])}")
    print(f"Recommendations: {', '.join(review['recommendations'])}\n")
    
    # Demo 4: IOC Extraction
    print("🕵️ Demo 4: IOC Extraction")
    print("-" * 27)
    log_entry = """Malware sample hash: a1b2c3d4e5f6789012345678901234567890abcdef
    Communication with 192.168.1.100:8080
    Downloads from http://malicious.example.com/payload.exe
    Creates file at C:\\Windows\\Temp\\malware.tmp"""
    
    iocs = utils.extract_indicators_of_compromise(log_entry)
    print("Extracted IOCs:")
    for ioc_type, values in iocs.items():
        if values:
            print(f"  {ioc_type}: {', '.join(values)}")
    print()
    
    # Demo 5: Security Recommendations
    print("📋 Demo 5: Security Recommendations")
    print("-" * 36)
    system = "E-commerce web application handling customer payments and personal data"
    recommendations = analyzer.generate_security_recommendations(system, ["PCI DSS", "GDPR"])
    print(f"System: {system}")
    print(f"Security Controls: {', '.join(recommendations['security_controls'])}")
    print(f"Implementation Effort: {recommendations['estimated_effort']}\n")
    
    print("🎉 Demo completed! CyberSecGPT is ready for cybersecurity analysis.")
    print("=" * 50)

if __name__ == "__main__":
    main()
