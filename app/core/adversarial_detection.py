"""Adversarial example detection and input preprocessing for images."""

from __future__ import annotations

import logging
import numpy as np
from typing import Optional, Tuple, List
from dataclasses import dataclass
from PIL import Image
import io

logger = logging.getLogger("nsfw_engine.core.adversarial_detection")


@dataclass
class AdversarialResult:
    """Result of adversarial example detection."""
    is_adversarial: bool
    confidence: float
    perturbation_score: float
    noise_level: float
    anomalies_detected: List[str]


class AdversarialDetector:
    """Detects adversarial examples in images."""
    
    def __init__(self):
        # Thresholds for detection
        self.perturbation_threshold = 0.05  # 5% perturbation
        self.noise_threshold = 0.1  # 10% noise
        self.anomaly_threshold = 0.8  # Confidence threshold for anomalies
        
        # Statistical thresholds
        self.mean_threshold = 0.5
        self.std_threshold = 0.3
        
        # Frequency analysis thresholds
        self.high_freq_threshold = 0.7
        self.low_freq_threshold = 0.3
    
    def _calculate_noise_level(self, image_array: np.ndarray) -> float:
        """Calculate noise level in image."""
        # Use high-frequency component as noise indicator
        # Simple Laplacian-based noise estimation
        if len(image_array.shape) == 3:
            # Convert to grayscale for noise calculation
            gray = np.mean(image_array, axis=2)
        else:
            gray = image_array
        
        # Calculate Laplacian (high-frequency component)
        laplacian = np.array([[0, 1, 0], [1, -4, 1], [0, 1, 0]])
        
        # Simple convolution (in production use scipy.ndimage.convolve)
        noise_sum = 0
        count = 0
        for i in range(1, gray.shape[0] - 1):
            for j in range(1, gray.shape[1] - 1):
                patch = gray[i-1:i+2, j-1:j+2]
                laplacian_value = np.sum(patch * laplacian)
                noise_sum += abs(laplacian_value)
                count += 1
        
        return noise_sum / count if count > 0 else 0
    
    def _calculate_perturbation_score(self, image_array: np.ndarray) -> float:
        """Calculate perturbation score based on statistical anomalies."""
        # Calculate statistical properties
        mean = np.mean(image_array)
        std = np.std(image_array)
        
        # Check for unusual statistical properties
        perturbation_score = 0.0
        
        # Mean deviation
        if abs(mean - self.mean_threshold) > 0.2:
            perturbation_score += 0.3
        
        # Standard deviation deviation
        if abs(std - self.std_threshold) > 0.2:
            perturbation_score += 0.3
        
        # Range check
        min_val = np.min(image_array)
        max_val = np.max(image_array)
        if min_val < -0.1 or max_val > 1.1:
            perturbation_score += 0.4
        
        return min(1.0, perturbation_score)
    
    def _detect_frequency_anomalies(self, image_array: np.ndarray) -> List[str]:
        """Detect frequency domain anomalies."""
        anomalies = []
        
        # Simple DCT approximation (in production use scipy.fftpack.dct)
        # For now, use simple statistical analysis
        
        # Check for excessive high-frequency content (noise)
        if len(image_array.shape) == 3:
            gray = np.mean(image_array, axis=2)
        else:
            gray = image_array
        
        # Calculate gradient magnitude
        grad_x = np.diff(gray, axis=1)
        grad_y = np.diff(gray, axis=0)
        gradient_magnitude = np.sqrt(grad_x**2 + grad_y**2)
        
        # High gradient indicates high frequency content
        high_freq_ratio = np.sum(gradient_magnitude > self.high_freq_threshold) / gradient_magnitude.size
        
        if high_freq_ratio > 0.5:
            anomalies.append("excessive_high_frequency")
        
        # Check for low-frequency anomalies (uniform regions with sudden changes)
        if np.std(gray) < 0.1:
            anomalies.append("low_variance")
        
        return anomalies
    
    def _preprocess_image(self, image_data: bytes) -> Optional[np.ndarray]:
        """Preprocess image for analysis."""
        try:
            # Load image
            img = Image.open(io.BytesIO(image_data))
            
            # Convert to RGB if necessary
            if img.mode != 'RGB':
                img = img.convert('RGB')
            
            # Resize to standard size for analysis
            img = img.resize((224, 224))
            
            # Convert to numpy array
            img_array = np.array(img)
            
            # Normalize to [0, 1]
            img_array = img_array.astype(np.float32) / 255.0
            
            return img_array
            
        except Exception as e:
            logger.error(f"Failed to preprocess image: {e}")
            return None
    
    def detect_adversarial(self, image_data: bytes) -> AdversarialResult:
        """Detect if image is an adversarial example."""
        result = AdversarialResult(
            is_adversarial=False,
            confidence=0.0,
            perturbation_score=0.0,
            noise_level=0.0,
            anomalies_detected=[]
        )
        
        # Preprocess image
        image_array = self._preprocess_image(image_data)
        if image_array is None:
            result.confidence = 1.0  # High confidence it's problematic
            result.anomalies_detected.append("preprocessing_failed")
            return result
        
        # Calculate noise level
        result.noise_level = self._calculate_noise_level(image_array)
        
        # Calculate perturbation score
        result.perturbation_score = self._calculate_perturbation_score(image_array)
        
        # Detect frequency anomalies
        result.anomalies_detected = self._detect_frequency_anomalies(image_array)
        
        # Determine if adversarial
        is_adversarial = False
        confidence = 0.0
        
        # High noise level
        if result.noise_level > self.noise_threshold:
            is_adversarial = True
            confidence += 0.3
            result.anomalies_detected.append("high_noise")
        
        # High perturbation score
        if result.perturbation_score > self.perturbation_threshold:
            is_adversarial = True
            confidence += 0.4
            result.anomalies_detected.append("high_perturbation")
        
        # Frequency anomalies
        if len(result.anomalies_detected) > 2:
            is_adversarial = True
            confidence += 0.3
        
        result.is_adversarial = is_adversarial
        result.confidence = min(1.0, confidence)
        
        return result
    
    def preprocess_for_model(self, image_data: bytes) -> Tuple[bytes, bool]:
        """Preprocess image for model inference with adversarial defense."""
        # Detect adversarial example
        detection = self.detect_adversarial(image_data)
        
        if detection.is_adversarial and detection.confidence > 0.7:
            logger.warning(f"Adversarial example detected with confidence {detection.confidence}")
            # Return original but mark as suspicious
            return image_data, True
        
        # Apply defensive preprocessing
        try:
            # Load and preprocess
            img = Image.open(io.BytesIO(image_data))
            if img.mode != 'RGB':
                img = img.convert('RGB')
            
            # Resize to standard size
            img = img.resize((224, 224))
            
            # Apply slight Gaussian blur to reduce adversarial perturbations
            # This is a simple defense - in production use more sophisticated methods
            img_array = np.array(img).astype(np.float32) / 255.0
            
            # Simple noise reduction (3x3 average filter)
            kernel = np.ones((3, 3)) / 9.0
            # Apply to each channel
            for c in range(3):
                channel = img_array[:, :, c]
                # Simple convolution (in production use scipy.ndimage.convolve)
                blurred = np.zeros_like(channel)
                for i in range(1, channel.shape[0] - 1):
                    for j in range(1, channel.shape[1] - 1):
                        patch = channel[i-1:i+2, j-1:j+2]
                        blurred[i, j] = np.sum(patch * kernel)
                img_array[:, :, c] = blurred
            
            # Convert back to image
            img_array = (img_array * 255).astype(np.uint8)
            img_processed = Image.fromarray(img_array)
            
            # Save to bytes
            output = io.BytesIO()
            img_processed.save(output, format='JPEG', quality=95)
            output.seek(0)
            
            return output.read(), False
            
        except Exception as e:
            logger.error(f"Preprocessing failed: {e}")
            return image_data, False


# Global detector instance
_adversarial_detector = AdversarialDetector()


def get_adversarial_detector() -> AdversarialDetector:
    """Get the global adversarial detector."""
    return _adversarial_detector


def detect_adversarial(image_data: bytes) -> AdversarialResult:
    """Detect adversarial example."""
    return _adversarial_detector.detect_adversarial(image_data)


def preprocess_for_model(image_data: bytes) -> Tuple[bytes, bool]:
    """Preprocess image for model with adversarial defense."""
    return _adversarial_detector.preprocess_for_model(image_data)
