"""
Anomaly detection wrapper around scikit-learn's IsolationForest
(README section 9).

Isolation Forest finds statistical outliers; it does not reconstruct
an attack chain or classify MITRE techniques on its own. Its output
here is therefore treated as ONE input signal (a confidence booster)
for the Risk Engine -- never a verdict by itself.
"""

import logging
from typing import Tuple

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)


class AnomalyDetector:
    def __init__(self, contamination: float = 0.1, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            contamination=contamination, random_state=random_state
        )
        self._fitted = False

    def fit(self, X: np.ndarray) -> None:
        if X.shape[0] < 2:
            logger.warning(
                "Not enough samples (%d) to fit IsolationForest; "
                "anomaly scores will default to neutral (50).", X.shape[0],
            )
            self._fitted = False
            return
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self._fitted = True

    def score(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """
        Return (is_anomaly, anomaly_score_0_100) for each row of X.
        anomaly_score is derived from sklearn's decision_function,
        rescaled to 0-100 where higher = more anomalous.
        """
        if not self._fitted or X.shape[0] == 0:
            # Neutral fallback: no model to compare against yet.
            return np.zeros(X.shape[0], dtype=bool), np.full(X.shape[0], 50.0)

        X_scaled = self.scaler.transform(X)
        raw_labels = self.model.predict(X_scaled)          # 1 = normal, -1 = anomaly
        decision = self.model.decision_function(X_scaled)  # higher = more normal

        is_anomaly = raw_labels == -1

        d_min, d_max = decision.min(), decision.max()
        if d_max - d_min < 1e-9:
            anomaly_score = np.full(X.shape[0], 50.0)
        else:
            normalized_normality = (decision - d_min) / (d_max - d_min)  # 0..1, higher = more normal
            anomaly_score = (1.0 - normalized_normality) * 100.0

        return is_anomaly, anomaly_score
