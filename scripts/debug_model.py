import joblib
import numpy as np

model = joblib.load('experiments/apk_candidate/apk_candidate_v0.1.0.joblib')

# Test with all zeros
X_zero = np.zeros((1, 4561))
prob_zero = model.predict_proba(X_zero)[0][0]
print(f"All zeros -> prob: {prob_zero:.6f}, pred: {int(prob_zero >= 0.2149)}")

# Test with all ones
X_one = np.ones((1, 4561))
prob_one = model.predict_proba(X_one)[0][0]
print(f"All ones  -> prob: {prob_one:.6f}, pred: {int(prob_one >= 0.2149)}")

# Test with single feature active
X_one_feat = np.zeros((1, 4561))
X_one_feat[0, 0] = 1.0
prob_one_feat = model.predict_proba(X_one_feat)[0][0]
print(f"One feat  -> prob: {prob_one_feat:.6f}, pred: {int(prob_one_feat >= 0.2149)}")
