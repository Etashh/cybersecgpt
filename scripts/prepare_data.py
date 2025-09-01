#!/usr/bin/env python3
"""
Data preparation script for CyberSecGPT.
"""

import argparse
import logging
from pathlib import Path
import sys

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.data import SecurityDataProcessor

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    parser = argparse.ArgumentParser(description="Prepare training data for CyberSecGPT")
    parser.add_argument(
        "--data-dir",
        type=str,
        default="./datasets",
        help="Directory to store processed datasets"
    )
    parser.add_argument(
        "--cve-data",
        type=str,
        default=None,
        help="Path to CVE data file (optional)"
    )
    parser.add_argument(
        "--save-individual",
        action="store_true",
        help="Save individual datasets separately"
    )
    
    args = parser.parse_args()
    
    logger.info("Starting data preparation for CyberSecGPT...")
    logger.info(f"Data directory: {args.data_dir}")
    
    # Initialize data processor
    processor = SecurityDataProcessor(data_dir=args.data_dir)
    
    # Create individual datasets
    logger.info("Creating CVE dataset...")
    cve_dataset = processor.create_cve_dataset(args.cve_data)
    
    logger.info("Creating threat analysis dataset...")
    threat_dataset = processor.create_threat_analysis_dataset()
    
    logger.info("Creating malware analysis dataset...")
    malware_dataset = processor.create_malware_analysis_dataset()
    
    logger.info("Creating incident response dataset...")
    incident_dataset = processor.create_incident_response_dataset()
    
    # Save individual datasets if requested
    if args.save_individual:
        logger.info("Saving individual datasets...")
        processor.save_dataset(cve_dataset, "cve")
        processor.save_dataset(threat_dataset, "threat_analysis")
        processor.save_dataset(malware_dataset, "malware_analysis")
        processor.save_dataset(incident_dataset, "incident_response")
    
    # Combine datasets
    logger.info("Combining datasets...")
    combined_dataset = processor.combine_datasets([
        cve_dataset, threat_dataset, malware_dataset, incident_dataset
    ])
    
    # Create train/eval split
    logger.info("Creating train/eval split...")
    train_dataset, eval_dataset = processor.create_training_dataset()
    
    # Save final datasets
    logger.info("Saving final training datasets...")
    processor.save_dataset(train_dataset, "train")
    processor.save_dataset(eval_dataset, "eval")
    processor.save_dataset(combined_dataset, "combined")
    
    # Print statistics
    logger.info("Data preparation completed!")
    logger.info(f"Total examples: {len(combined_dataset)}")
    logger.info(f"Training examples: {len(train_dataset)}")
    logger.info(f"Evaluation examples: {len(eval_dataset)}")
    
    # Print sample data
    logger.info("\nSample training examples:")
    for i, example in enumerate(train_dataset.select(range(min(3, len(train_dataset))))):
        logger.info(f"Example {i+1}:")
        logger.info(f"  Prompt: {example['prompt'][:100]}...")
        logger.info(f"  Response: {example['response'][:100]}...")
        logger.info("-" * 40)


if __name__ == "__main__":
    main()
