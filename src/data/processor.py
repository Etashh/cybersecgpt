"""
Data processing and dataset utilities for CyberSecGPT.
"""

import json
import pandas as pd
from datasets import Dataset, DatasetDict
from typing import List, Dict, Any, Optional, Tuple
import logging
import requests
from pathlib import Path
import re

logger = logging.getLogger(__name__)


class SecurityDataProcessor:
    """
    Processes and prepares cybersecurity data for training CyberSecGPT.
    """
    
    def __init__(self, data_dir: str = "./datasets"):
        """
        Initialize the data processor.
        
        Args:
            data_dir: Directory to store processed datasets
        """
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(exist_ok=True)
        
    def create_cve_dataset(self, cve_data_path: Optional[str] = None) -> Dataset:
        """
        Create a dataset from CVE (Common Vulnerabilities and Exposures) data.
        
        Args:
            cve_data_path: Path to CVE data file, if None will create sample data
            
        Returns:
            Processed CVE dataset
        """
        if cve_data_path and Path(cve_data_path).exists():
            with open(cve_data_path, 'r') as f:
                cve_data = json.load(f)
        else:
            # Create sample CVE data for demonstration
            cve_data = self._create_sample_cve_data()
            
        processed_data = []
        
        for cve in cve_data:
            # Format CVE data for training
            prompt = f"[CVE] Analyze CVE-{cve['id']}: {cve['description']} [/CVE]"
            
            response = f"This vulnerability affects {cve['affected_systems']}. " \
                      f"CVSS Score: {cve['cvss_score']}. " \
                      f"Severity: {cve['severity']}. " \
                      f"Mitigation: {cve['mitigation']}"
            
            processed_data.append({
                "prompt": prompt,
                "response": response,
                "cve_id": cve['id'],
                "severity": cve['severity']
            })
        
        dataset = Dataset.from_list(processed_data)
        logger.info(f"Created CVE dataset with {len(processed_data)} entries")
        
        return dataset
    
    def create_threat_analysis_dataset(self) -> Dataset:
        """
        Create a dataset for threat analysis training.
        
        Returns:
            Threat analysis dataset
        """
        threat_scenarios = [
            {
                "threat": "SQL injection attack on web application login form",
                "analysis": "This is a critical web application vulnerability that allows attackers to "
                          "manipulate database queries through user input. The attacker can bypass "
                          "authentication, extract sensitive data, or modify database contents.",
                "severity": "high",
                "recommendations": [
                    "Use parameterized queries",
                    "Implement input validation",
                    "Apply principle of least privilege to database accounts"
                ]
            },
            {
                "threat": "Suspicious network traffic to known malicious IP addresses",
                "analysis": "Network traffic to blacklisted IP addresses indicates potential malware "
                          "communication or data exfiltration. This could be part of a botnet or "
                          "command and control communication.",
                "severity": "medium",
                "recommendations": [
                    "Block traffic to malicious IPs",
                    "Investigate affected systems",
                    "Run malware scans on source machines"
                ]
            },
            {
                "threat": "Brute force attack detected on SSH service",
                "analysis": "Multiple failed login attempts from various IP addresses targeting SSH "
                          "service indicates a distributed brute force attack. This threatens system "
                          "integrity and could lead to unauthorized access.",
                "severity": "medium",
                "recommendations": [
                    "Implement rate limiting",
                    "Use key-based authentication",
                    "Configure fail2ban or similar tools"
                ]
            }
        ]
        
        processed_data = []
        
        for scenario in threat_scenarios:
            prompt = f"[THREAT] {scenario['threat']} [/THREAT]"
            
            response = f"{scenario['analysis']} Severity: {scenario['severity']}. " \
                      f"Recommendations: {'; '.join(scenario['recommendations'])}"
            
            processed_data.append({
                "prompt": prompt,
                "response": response,
                "threat_type": scenario['threat'].split()[0].lower(),
                "severity": scenario['severity']
            })
        
        dataset = Dataset.from_list(processed_data)
        logger.info(f"Created threat analysis dataset with {len(processed_data)} entries")
        
        return dataset
    
    def create_malware_analysis_dataset(self) -> Dataset:
        """
        Create a dataset for malware analysis training.
        
        Returns:
            Malware analysis dataset
        """
        malware_samples = [
            {
                "hash": "a1b2c3d4e5f6...",
                "family": "Trojan.Generic",
                "behavior": "Establishes persistence, steals credentials, communicates with C2",
                "iocs": ["malicious.domain.com", "192.168.1.100", "evil.exe"],
                "analysis": "This trojan establishes persistence through registry modifications, "
                          "harvests stored credentials, and communicates with command and control "
                          "servers for additional payload delivery."
            },
            {
                "hash": "f6e5d4c3b2a1...",
                "family": "Ransomware.Crypto",
                "behavior": "Encrypts files, demands ransom, deletes shadow copies",
                "iocs": ["ransom-note.txt", ".encrypted", "bitcoin-address"],
                "analysis": "Crypto-ransomware that encrypts user files with strong encryption, "
                          "deletes system restore points, and displays ransom demands. Recovery "
                          "without decryption key is extremely difficult."
            }
        ]
        
        processed_data = []
        
        for sample in malware_samples:
            prompt = f"[MALWARE] Analyze malware sample {sample['hash']} [/MALWARE]"
            
            response = f"Malware Family: {sample['family']}. " \
                      f"Behavior: {sample['behavior']}. " \
                      f"IOCs: {', '.join(sample['iocs'])}. " \
                      f"Analysis: {sample['analysis']}"
            
            processed_data.append({
                "prompt": prompt,
                "response": response,
                "malware_family": sample['family'],
                "hash": sample['hash']
            })
        
        dataset = Dataset.from_list(processed_data)
        logger.info(f"Created malware analysis dataset with {len(processed_data)} entries")
        
        return dataset
    
    def create_incident_response_dataset(self) -> Dataset:
        """
        Create a dataset for incident response training.
        
        Returns:
            Incident response dataset
        """
        incidents = [
            {
                "incident": "Data breach affecting customer database",
                "response": "1. Contain the breach by isolating affected systems. "
                          "2. Assess the scope of compromised data. "
                          "3. Notify stakeholders and authorities as required. "
                          "4. Implement remediation measures. "
                          "5. Conduct post-incident analysis.",
                "priority": "critical"
            },
            {
                "incident": "Phishing email campaign targeting employees",
                "response": "1. Block sender and remove emails from inboxes. "
                          "2. Identify users who clicked malicious links. "
                          "3. Reset passwords for affected accounts. "
                          "4. Conduct security awareness training. "
                          "5. Update email filtering rules.",
                "priority": "high"
            }
        ]
        
        processed_data = []
        
        for incident in incidents:
            prompt = f"[INCIDENT] How should we respond to: {incident['incident']} [/INCIDENT]"
            
            response = f"Priority: {incident['priority']}. Response steps: {incident['response']}"
            
            processed_data.append({
                "prompt": prompt,
                "response": response,
                "incident_type": incident['incident'].split()[0].lower(),
                "priority": incident['priority']
            })
        
        dataset = Dataset.from_list(processed_data)
        logger.info(f"Created incident response dataset with {len(processed_data)} entries")
        
        return dataset
    
    def combine_datasets(self, datasets: List[Dataset]) -> Dataset:
        """
        Combine multiple datasets into a single training dataset.
        
        Args:
            datasets: List of datasets to combine
            
        Returns:
            Combined dataset
        """
        combined_data = []
        
        for dataset in datasets:
            combined_data.extend(dataset.to_list())
        
        combined_dataset = Dataset.from_list(combined_data)
        logger.info(f"Combined {len(datasets)} datasets into {len(combined_data)} total examples")
        
        return combined_dataset
    
    def create_training_dataset(self) -> Tuple[Dataset, Dataset]:
        """
        Create complete training and validation datasets.
        
        Returns:
            Tuple of (train_dataset, eval_dataset)
        """
        # Create individual datasets
        cve_dataset = self.create_cve_dataset()
        threat_dataset = self.create_threat_analysis_dataset()
        malware_dataset = self.create_malware_analysis_dataset()
        incident_dataset = self.create_incident_response_dataset()
        
        # Combine all datasets
        full_dataset = self.combine_datasets([
            cve_dataset, threat_dataset, malware_dataset, incident_dataset
        ])
        
        # Split into train/eval
        split_dataset = full_dataset.train_test_split(test_size=0.2, seed=42)
        
        train_dataset = split_dataset['train']
        eval_dataset = split_dataset['test']
        
        logger.info(f"Created training dataset with {len(train_dataset)} examples")
        logger.info(f"Created evaluation dataset with {len(eval_dataset)} examples")
        
        return train_dataset, eval_dataset
    
    def _create_sample_cve_data(self) -> List[Dict[str, Any]]:
        """Create sample CVE data for demonstration purposes."""
        return [
            {
                "id": "2023-1234",
                "description": "Buffer overflow in network service allows remote code execution",
                "affected_systems": "Linux servers running vulnerable network daemon",
                "cvss_score": 9.8,
                "severity": "critical",
                "mitigation": "Update to patched version 2.1.5 or disable network service"
            },
            {
                "id": "2023-5678", 
                "description": "SQL injection vulnerability in web application user authentication",
                "affected_systems": "Web applications using vulnerable authentication module",
                "cvss_score": 8.1,
                "severity": "high",
                "mitigation": "Apply security patch and implement input validation"
            },
            {
                "id": "2023-9012",
                "description": "Cross-site scripting vulnerability in web form validation",
                "affected_systems": "Web applications with user input forms",
                "cvss_score": 6.1,
                "severity": "medium",
                "mitigation": "Sanitize user input and implement Content Security Policy"
            }
        ]
    
    def preprocess_for_training(self, dataset: Dataset, tokenizer) -> Dataset:
        """
        Preprocess dataset for model training.
        
        Args:
            dataset: Raw dataset
            tokenizer: Model tokenizer
            
        Returns:
            Preprocessed dataset ready for training
        """
        def tokenize_function(examples):
            # Combine prompt and response for causal language modeling
            full_texts = [
                f"{prompt} {response}" 
                for prompt, response in zip(examples['prompt'], examples['response'])
            ]
            
            # Tokenize
            tokenized = tokenizer(
                full_texts,
                truncation=True,
                padding=True,
                max_length=512,
                return_tensors="pt"
            )
            
            # For causal LM, labels are the same as input_ids
            tokenized['labels'] = tokenized['input_ids'].copy()
            
            return tokenized
        
        # Apply tokenization
        tokenized_dataset = dataset.map(
            tokenize_function,
            batched=True,
            remove_columns=dataset.column_names
        )
        
        return tokenized_dataset
    
    def save_dataset(self, dataset: Dataset, name: str):
        """Save dataset to disk."""
        save_path = self.data_dir / f"{name}_dataset"
        dataset.save_to_disk(str(save_path))
        logger.info(f"Dataset saved to {save_path}")
    
    def load_dataset(self, name: str) -> Dataset:
        """Load dataset from disk."""
        load_path = self.data_dir / f"{name}_dataset"
        dataset = Dataset.load_from_disk(str(load_path))
        logger.info(f"Dataset loaded from {load_path}")
        return dataset
