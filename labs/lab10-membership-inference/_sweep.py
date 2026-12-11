# -*- coding: utf-8 -*-
"""临时调参脚本（实验完成后删除），不属于交付物。"""
import importlib.util
import os

import numpy as np

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("mi", os.path.join(here, "membership_inference.py"))
mi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mi)
mi.setup_utf8()

seed = 42
ds = mi.build_datasets(seed, 800, 800, 1600, 20, 0.35)
x_pool, y_pool = ds["shadow_pool"]
x_mem, y_mem = ds["target_member"]
x_non, y_non = ds["target_nonmember"]
val = ds["early_stop_val"]
epochs, n_shadows = 250, 8

print("== L2 强度、早停 patience、加噪 sigma ==")
for l2 in [0.0, 0.2, 0.5, 1.0]:
    target, _ = mi.train_mlp(x_mem, y_mem, mi.rng_for(seed, 2), epochs=epochs, l2=l2)
    shadows, splits = mi.train_shadows(seed, x_pool, y_pool, n_shadows=n_shadows,
                                       config={"l2": l2, "early_stop": False, "epochs": epochs}, val_data=val)
    sm, sn = mi.collect_shadow_scores(shadows, splits, x_pool, y_pool)
    thr = mi.choose_threshold_by_youden(sm, sn)
    m = mi.attack_metrics(target.true_label_probs(x_mem, y_mem), target.true_label_probs(x_non, y_non), thr)
    print(f"l2={l2:<5} train={mi.accuracy(target, x_mem, y_mem):.3f} test={mi.accuracy(target, x_non, y_non):.3f} "
          f"tp={mi.accuracy(target, x_mem, y_mem):.3f} adv={m['advantage']:.3f} auc={m['auc']:.3f} thr={thr:.3f}")

for patience in [2, 4, 8]:
    target, te = mi.train_mlp(x_mem, y_mem, mi.rng_for(seed, 2), epochs=epochs,
                              early_stop=val, patience=patience)
    shadows, splits = mi.train_shadows(seed, x_pool, y_pool, n_shadows=n_shadows,
                                       config={"l2": 0.0, "early_stop": True, "epochs": epochs}, val_data=val)
    sm, sn = mi.collect_shadow_scores(shadows, splits, x_pool, y_pool)
    thr = mi.choose_threshold_by_youden(sm, sn)
    m = mi.attack_metrics(target.true_label_probs(x_mem, y_mem), target.true_label_probs(x_non, y_non), thr)
    print(f"patience={patience} epochs={te} train={mi.accuracy(target, x_mem, y_mem):.3f} "
          f"test={mi.accuracy(target, x_non, y_non):.3f} adv={m['advantage']:.3f} auc={m['auc']:.3f}")

target, _ = mi.train_mlp(x_mem, y_mem, mi.rng_for(seed, 2), epochs=epochs)
for sigma in [1.5, 2.5, 3.0, 4.0]:
    rng = mi.rng_for(seed, 6, 1)
    m = mi.attack_metrics(target.true_label_probs(x_mem, y_mem, noise_sigma=sigma, rng=mi.rng_for(seed, 5, 1)),
                          target.true_label_probs(x_non, y_non, noise_sigma=sigma, rng=mi.rng_for(seed, 5, 1)),
                          0.99)
    # 仅看阈值无关的 AUC 与准确率
    acc = mi.accuracy(target, x_non, y_non, noise_sigma=sigma, rng=mi.rng_for(seed, 6, 2))
    print(f"sigma={sigma}: test_acc={acc:.3f}  p_true_auc={m['auc']:.3f}")
