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
    """Detects adversarial examples in images with advanced defenses."""
    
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
        
        # Advanced defense parameters
        self.jpeg_quality = 85  # JPEG compression quality
        self.resize_factor = 0.9  # Resize factor for transformation
        self.bit_depth_reduction = 4  # Reduce bit depth
        self.random_crop_size = 200  # Random crop size
        
        # Ensemble defense
        self.use_ensemble = True
        self.ensemble_threshold = 0.6  # Threshold for ensemble detection
    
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
        
        # Calculate gradient magnitude (grad_x and grad_y have different
        # shapes: (H, W-1) vs (H-1, W) — align to the common region first)
        grad_x = np.diff(gray, axis=1)
        grad_y = np.diff(gray, axis=0)
        h = min(grad_x.shape[0], grad_y.shape[0])
        w = min(grad_x.shape[1], grad_y.shape[1])
        gradient_magnitude = np.sqrt(grad_x[:h, :w] ** 2 + grad_y[:h, :w] ** 2)
        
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
    
    def _apply_input_transformations(self, image_array: np.ndarray) -> List[np.ndarray]:
        """Apply various input transformations for ensemble defense."""
        transformations = []
        
        # Original
        transformations.append(image_array)
        
        # JPEG compression simulation
        try:
            # Convert to uint8 for JPEG simulation
            img_uint8 = (image_array * 255).astype(np.uint8)
            img_pil = Image.fromarray(img_uint8)
            output = io.BytesIO()
            img_pil.save(output, format='JPEG', quality=self.jpeg_quality)
            output.seek(0)
            img_compressed = Image.open(output)
            img_array_compressed = np.array(img_compressed).astype(np.float32) / 255.0
            transformations.append(img_array_compressed)
        except Exception as e:
            logger.debug(f"JPEG transformation failed: {e}")
        
        # Resize transformation
        try:
            h, w = image_array.shape[:2]
            new_h, new_w = int(h * self.resize_factor), int(w * self.resize_factor)
            img_resized = Image.fromarray((image_array * 255).astype(np.uint8)).resize((new_w, new_h))
            img_array_resized = np.array(img_resized).astype(np.float32) / 255.0
            # Resize back to original
            img_array_resized = np.array(Image.fromarray((img_array_resized * 255).astype(np.uint8)).resize((w, h))).astype(np.float32) / 255.0
            transformations.append(img_array_resized)
        except Exception as e:
            logger.debug(f"Resize transformation failed: {e}")
        
        # Bit depth reduction
        try:
            img_quantized = np.round(image_array * (2**self.bit_depth_reduction)) / (2**self.bit_depth_reduction)
            transformations.append(img_quantized)
        except Exception as e:
            logger.debug(f"Bit depth transformation failed: {e}")
        
        # Random crop
        try:
            h, w = image_array.shape[:2]
            if h > self.random_crop_size and w > self.random_crop_size:
                start_h = np.random.randint(0, h - self.random_crop_size)
                start_w = np.random.randint(0, w - self.random_crop_size)
                crop = image_array[start_h:start_h+self.random_crop_size, start_w:start_w+self.random_crop_size]
                # Resize back to original
                img_crop = Image.fromarray((crop * 255).astype(np.uint8)).resize((w, h))
                img_array_crop = np.array(img_crop).astype(np.float32) / 255.0
                transformations.append(img_array_crop)
        except Exception as e:
            logger.debug(f"Random crop transformation failed: {e}")
        
        return transformations
    
    def _ensemble_detection(self, image_data: bytes) -> Tuple[bool, float, List[str]]:
        """Ensemble detection using multiple transformations."""
        image_array = self._preprocess_image(image_data)
        if image_array is None:
            return True, 1.0, ["preprocessing_failed"]
        
        # Apply transformations
        transformations = self._apply_input_transformations(image_array)
        
        detection_results = []
        all_anomalies = []
        
        # Run detection on each transformation
        for i, transformed_array in enumerate(transformations):
            # Calculate metrics for this transformation
            noise_level = self._calculate_noise_level(transformed_array)
            perturbation_score = self._calculate_perturbation_score(transformed_array)
            anomalies = self._detect_frequency_anomalies(transformed_array)
            
            # Determine if this transformation detects adversarial
            is_adversarial = False
            confidence = 0.0
            
            if noise_level > self.noise_threshold:
                is_adversarial = True
                confidence += 0.3
            
            if perturbation_score > self.perturbation_threshold:
                is_adversarial = True
                confidence += 0.4
            
            if len(anomalies) > 2:
                is_adversarial = True
                confidence += 0.3
            
            detection_results.append((is_adversarial, confidence))
            all_anomalies.extend(anomalies)
        
        # Ensemble decision
        adversarial_count = sum(1 for is_adv, _ in detection_results if is_adv)
        avg_confidence = sum(conf for _, conf in detection_results) / len(detection_results)
        
        # If majority of transformations detect adversarial
        is_adversarial = adversarial_count > len(detection_results) * 0.5
        
        return is_adversarial, avg_confidence, list(set(all_anomalies))
    
    def detect_adversarial(self, image_data: bytes) -> AdversarialResult:
        """Detect if image is an adversarial example with ensemble defense."""
        result = AdversarialResult(
            is_adversarial=False,
            confidence=0.0,
            perturbation_score=0.0,
            noise_level=0.0,
            anomalies_detected=[]
        )
        
        # Use ensemble detection if enabled
        if self.use_ensemble:
            is_adversarial, confidence, anomalies = self._ensemble_detection(image_data)
            result.is_adversarial = is_adversarial
            result.confidence = confidence
            result.anomalies_detected = anomalies
            
            # Still calculate individual metrics for reporting
            image_array = self._preprocess_image(image_data)
            if image_array is not None:
                result.noise_level = self._calculate_noise_level(image_array)
                result.perturbation_score = self._calculate_perturbation_score(image_array)
        else:
            # Original single-method detection
            image_array = self._preprocess_image(image_data)
            if image_array is None:
                result.confidence = 1.0
                result.anomalies_detected.append("preprocessing_failed")
                return result
            
            result.noise_level = self._calculate_noise_level(image_array)
            result.perturbation_score = self._calculate_perturbation_score(image_array)
            result.anomalies_detected = self._detect_frequency_anomalies(image_array)
            
            is_adversarial = False
            confidence = 0.0
            
            if result.noise_level > self.noise_threshold:
                is_adversarial = True
                confidence += 0.3
                result.anomalies_detected.append("high_noise")
            
            if result.perturbation_score > self.perturbation_threshold:
                is_adversarial = True
                confidence += 0.4
                result.anomalies_detected.append("high_perturbation")
            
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
