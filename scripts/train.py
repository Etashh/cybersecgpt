#!/usr/bin/env python3
"""
Training script for CyberSecGPT.
"""

import argparse
import logging
import yaml
from pathlib import Path
import sys

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.models import CyberSecGPTModel
from src.data import SecurityDataProcessor

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def load_config(config_path: str) -> dict:
    """Load training configuration from YAML file."""
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        return config
    except Exception as e:
        logger.error(f"Error loading config: {str(e)}")
        return {}


def main():
    parser = argparse.ArgumentParser(description="Train CyberSecGPT model")
    parser.add_argument(
        "--config", 
        type=str, 
        default="configs/base_config.yaml",
        help="Path to configuration file"
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="./models/cybersec_gpt",
        help="Directory to save trained model"
    )
    parser.add_argument(
        "--base-model",
        type=str,
        default="microsoft/DialoGPT-medium",
        help="Base model to fine-tune"
    )
    parser.add_argument(
        "--epochs",
        type=int,
        default=3,
        help="Number of training epochs"
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=4,
        help="Training batch size"
    )
    parser.add_argument(
        "--learning-rate",
        type=float,
        default=5e-5,
        help="Learning rate"
    )
    parser.add_argument(
        "--no-eval",
        action="store_true",
        help="Skip evaluation during training"
    )
    
    args = parser.parse_args()
    
    logger.info("Starting CyberSecGPT training...")
    logger.info(f"Base model: {args.base_model}")
    logger.info(f"Output directory: {args.output_dir}")
    logger.info(f"Epochs: {args.epochs}")
    logger.info(f"Batch size: {args.batch_size}")
    logger.info(f"Learning rate: {args.learning_rate}")
    
    # Load configuration if provided
    config = {}
    if Path(args.config).exists():
        config = load_config(args.config)
        logger.info(f"Loaded configuration from {args.config}")
    
    # Initialize model
    model = CyberSecGPTModel(
        model_name=args.base_model,
        max_length=config.get("max_length", 512)
    )
    
    # Initialize data processor
    data_processor = SecurityDataProcessor()
    
    # Create training dataset
    logger.info("Creating training dataset...")
    train_dataset, eval_dataset = data_processor.create_training_dataset()
    
    # Preprocess data for training
    logger.info("Preprocessing data for training...")
    train_dataset = data_processor.preprocess_for_training(train_dataset, model.tokenizer)
    
    eval_dataset_processed = None
    if not args.no_eval and eval_dataset:
        eval_dataset_processed = data_processor.preprocess_for_training(eval_dataset, model.tokenizer)
    
    # Start fine-tuning
    logger.info("Starting fine-tuning process...")
    model.fine_tune(
        train_dataset=train_dataset,
        eval_dataset=eval_dataset_processed,
        output_dir=args.output_dir,
        num_train_epochs=args.epochs,
        learning_rate=args.learning_rate,
        per_device_train_batch_size=args.batch_size
    )
    
    logger.info("Training completed successfully!")
    logger.info(f"Model saved to: {args.output_dir}")
    
    # Test the trained model
    logger.info("Testing trained model...")
    test_prompts = [
        "[THREAT] SQL injection attack detected on web application [/THREAT]",
        "[VULN] Buffer overflow vulnerability in network service [/VULN]",
        "[INCIDENT] Suspicious network traffic to unknown IP addresses [/INCIDENT]"
    ]
    
    for prompt in test_prompts:
        response = model.generate_response(prompt, max_new_tokens=128)
        logger.info(f"Prompt: {prompt}")
        logger.info(f"Response: {response}")
        logger.info("-" * 50)


if __name__ == "__main__":
    main()
