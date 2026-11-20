with open('scripts/train_apk_models.py', 'r') as f:
    lines = f.readlines()

new_lines = []
i = 0
while i < len(lines):
    if 'artifacts = save_model_artifacts("apk_candidate",' in lines[i]:
        j = i
        while j < len(lines) and '{"seed": SEED, "model": best_model_name})' not in lines[j]:
            j += 1
        j += 1
        new_lines.append('    artifacts = save_model_artifacts(models[best_model_name]["model"], best_model_name,\n')
        new_lines.append('                                     {"feature_mapping": str(MAPPING_CSV),\n')
        new_lines.append('                                      "vocabulary": str(VOCAB_TXT)},\n')
        new_lines.append('                                     best_threshold,\n')
        new_lines.append('                                     models[best_model_name]["val_metrics"],\n')
        new_lines.append('                                     train_config)\n')
        i = j
    else:
        new_lines.append(lines[i])
        i += 1

with open('scripts/train_apk_models.py', 'w') as f:
    f.writelines(new_lines)
print("Fixed")
