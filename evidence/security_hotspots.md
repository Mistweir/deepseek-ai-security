# 安全热点静态扫描结果（triage）

> 工具：`meta/scan_repos.py`；方法：对已落盘仓库（43 个；`deepseek-harness` 因体量过大改为人工精选证据）的文本文件做正则分类计数。
> 说明：命中数 ≠ 漏洞数。很多命中是**设计使然**（如推理仓库必须 `from_pretrained`），
> 本表用于把人工审计注意力引导到高价值区域。逐条证据见 `security_hotspots.json`。

| 仓库 | 文本行数 | deserialization | code_execution | model_loading | network | secrets | infra | crypto | ml_infra | 合计 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3FS | 175880 | 2 | 35 | 0 | 15 | 1 | 22 | 7 | 176 | 258 |
| DeepEP | 22175 | 0 | 29 | 0 | 1 | 0 | 1 | 7 | 239 | 277 |
| DeepEP-Ascend | 18737 | 0 | 24 | 0 | 1 | 0 | 0 | 9 | 21 | 55 |
| DeepGEMM | 42702 | 0 | 50 | 0 | 2 | 0 | 0 | 2 | 40 | 94 |
| DeepGEMM-Ascend | 29703 | 0 | 25 | 0 | 0 | 0 | 0 | 3 | 39 | 67 |
| DeepInfer | 71371 | 1 | 12 | 7 | 13 | 0 | 0 | 10 | 23 | 66 |
| DeepJIT | 13048 | 0 | 75 | 0 | 0 | 0 | 0 | 0 | 27 | 102 |
| DeepSeek-Coder | 19995 | 0 | 89 | 84 | 2 | 0 | 0 | 5 | 0 | 180 |
| DeepSeek-Coder-V2 | 696 | 0 | 0 | 25 | 0 | 0 | 0 | 0 | 0 | 25 |
| DeepSeek-LLM | 3318 | 0 | 0 | 17 | 0 | 0 | 1 | 0 | 0 | 18 |
| DeepSeek-Math | 9368 | 0 | 21 | 58 | 3 | 0 | 0 | 0 | 0 | 82 |
| DeepSeek-Math-V2 | 1383 | 1 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| DeepSeek-MoE | 693 | 0 | 0 | 19 | 0 | 0 | 0 | 0 | 0 | 19 |
| DeepSeek-OCR | 3448 | 1 | 12 | 23 | 0 | 0 | 0 | 2 | 0 | 38 |
| DeepSeek-OCR-2 | 3411 | 2 | 12 | 23 | 0 | 0 | 0 | 2 | 0 | 39 |
| DeepSeek-Prover-V1.5 | 3632 | 1 | 3 | 8 | 0 | 0 | 0 | 2 | 0 | 14 |
| DeepSeek-Prover-V2 | 170 | 0 | 0 | 6 | 0 | 0 | 0 | 0 | 0 | 6 |
| DeepSeek-R1 | 277 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DeepSeek-V2 | 387 | 0 | 0 | 20 | 0 | 0 | 0 | 0 | 0 | 20 |
| DeepSeek-V3 | 1940 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 1 | 4 |
| DeepSeek-V3.2-Exp | 1674 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 1 | 4 |
| DeepSeek-VL | 4864 | 2 | 1 | 29 | 16 | 0 | 1 | 0 | 0 | 49 |
| DeepSelect | 9368 | 0 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 10 |
| DeepSpec | 15335 | 6 | 8 | 43 | 8 | 2 | 3 | 4 | 3 | 77 |
| DualPipe | 1459 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 2 | 3 |
| EPLB | 231 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Engram | 520 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| FlashMLA | 27793 | 0 | 5 | 0 | 0 | 0 | 0 | 9 | 2 | 16 |
| Janus | 10405 | 2 | 0 | 101 | 26 | 0 | 1 | 0 | 0 | 130 |
| LPLB | 2471 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| TileKernels | 27721 | 0 | 2 | 0 | 0 | 0 | 0 | 2 | 5 | 9 |
| awesome-deepseek-agent | 4196 | 0 | 0 | 0 | 0 | 14 | 14 | 0 | 0 | 28 |
| awesome-deepseek-coder | 129 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| awesome-deepseek-integration | 11201 | 0 | 0 | 0 | 0 | 13 | 7 | 0 | 0 | 20 |
| chat-demo | 22905 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 4 |
| clangd-ascend | 8092 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| deepseek-recipe | 28137 | 0 | 0 | 0 | 15 | 0 | 4 | 0 | 0 | 19 |
| dsh-libreoffice-kit | 43199 | 0 | 17 | 0 | 6 | 9 | 0 | 0 | 4 | 36 |
| dsh-node-addon-require-builtin | 13109 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 2 | 3 |
| dsh-superagent-prototype | 36792 | 0 | 17 | 0 | 8 | 1 | 1 | 0 | 0 | 27 |
| open-infra-index | 245 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| profile-data | 30 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| smallpond | 16176 | 0 | 9 | 0 | 2 | 0 | 0 | 16 | 1 | 28 |

## 高价值命中（跨仓库）

### deserialization（18 条）

- `3FS/deploy/data_placement/src/model/data_placement.py:525` **pickle.load(s)** — `existing_incidence_matrix = pickle.load(fin)`
- `3FS/deploy/data_placement/src/setup/gen_chain_table.py:87` **pickle.load(s)** — `incidence_matrix = pickle.load(fin)`
- `DeepInfer/deepinfer/distributed/shm_broadcast.py:104` **pickle.load(s)** — `return pickle.loads(self._ring.recv(nbytes))`
- `DeepSeek-Math-V2/inference/generate.py:110` **pickle.load(s)** — `meta_data = pickle.load(f)`
- `DeepSeek-OCR/DeepSeek-OCR-master/DeepSeek-OCR-vllm/deepencoder/sam_vary_sdpa.py:519` **torch.load** — `state_dict = torch.load(checkpoint)`
- `DeepSeek-OCR-2/DeepSeek-OCR2-master/DeepSeek-OCR2-vllm/deepencoderv2/qwen2_d2e.py:311` **torch.load** — `state_dict = torch.load(checkpoint)`
- `DeepSeek-OCR-2/DeepSeek-OCR2-master/DeepSeek-OCR2-vllm/deepencoderv2/sam_vary_sdpa.py:519` **torch.load** — `state_dict = torch.load(checkpoint)`
- `DeepSeek-Prover-V1.5/prover/algorithms/rmax_tree_search.py:151` **pickle.load(s)** — `ckpt_info = pickle.load(pkl_f)`
- `DeepSeek-VL/deepseek_vl/models/sam.py:581` **torch.load** — `state_dict = torch.load(ckpt_path)`
- `DeepSeek-VL/deepseek_vl/models/siglip_vit.py:673` **torch.load** — `state_dict = torch.load(ckpt_path, map_location="cpu")`
- `DeepSpec/deepspec/data/jsonl_dataset.py:93` **pickle.load(s)** — `cached = pickle.load(handle)`
- `DeepSpec/deepspec/trainer/ckpt_manager.py:97` **torch.load** — `checkpoint = torch.load(state_path, map_location="cpu", weights_only=False)`
- `DeepSpec/eval_datasets/arena-hard-v2.jsonl:225` **pickle.load(s)** — `{"turns": ["We have app.py:\nfrom unittest import result\nfrom flask import Flask, request, redirect, url_for, flash, jsonify, render_templa`
- `DeepSpec/eval_datasets/arena-hard-v2.jsonl:67` **joblib.load** — `{"turns": ["class FeaturePenalizer(BasePenalizer):\n    \"\"\"\n    Feature penalization with TensorFlow.\n\n    Source (by jrb): https://gi`
- `DeepSpec/eval_datasets/swe-bench.jsonl:126` **pickle.load(s)** — `{"turns": ["Problem Statement:\n[Bug]: DPI of a figure is doubled after unpickling on M1 Mac\n### Bug summary\r\n\r\nWhen a figure is unpick`
- `DeepSpec/eval_datasets/swe-bench.jsonl:237` **pickle.load(s)** — `{"turns": ["Problem Statement:\nPython 2->3 pickle fails with float-containing expressions\nDumping a pickled sympy expression containing a `
- `Janus/janus/janusflow/models/siglip_vit.py:683` **torch.load** — `state_dict = torch.load(ckpt_path, map_location="cpu")`
- `Janus/janus/models/siglip_vit.py:673` **torch.load** — `state_dict = torch.load(ckpt_path, map_location="cpu")`

### code_execution（457 条）

- `3FS/setup.py:12` **subprocess generic** — `rev = subprocess.check_output(['git', 'rev-parse', '--short', 'HEAD']).decode('ascii').rstrip()`
- `3FS/setup.py:78` **subprocess generic** — `subprocess.check_call(["cmake", "-S", ext.sourcedir] + cmake_args, cwd=build_temp)`
- `3FS/setup.py:79` **subprocess generic** — `subprocess.check_call(["cmake", "--build", ".", "--target", "hf3fs_py_usrbio"] + build_args, cwd=build_temp)`
- `3FS/src/common/utils/SysResource.cc:73` **exec** — `Result<std::string> SysResource::exec(std::string_view cmd) {`
- `3FS/src/common/utils/SysResource.cc:107` **exec** — `auto blkidResult = SysResource::exec("blkid -s UUID");`
- `3FS/src/common/utils/SysResource.cc:155` **exec** — `auto lsblkResult = SysResource::exec("lsblk -o MOUNTPOINT,MODEL --json");`
- `3FS/src/common/utils/SysResource.h:19` **exec** — `static Result<std::string> exec(std::string_view cmd);`
- `3FS/tests/client/TestMetaClient.cc:1428` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/client/TestMetaClient.cc:1591` **exec** — `CPUExecutorGroup exec(2, "TestMetaClientMock");`
- `3FS/tests/common/kv/fdb/TestFDBTransaction.cc:214` **exec** — `folly::CPUThreadPoolExecutor exec(1);`
- `3FS/tests/common/net/TestEcho.cc:346` **exec** — `folly::CPUThreadPoolExecutor exec(numThreads);`
- `3FS/tests/common/net/ib/TestRDMA.cc:287` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/net/ib/TestRDMA.cc:308` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/net/ib/TestRDMA.cc:331` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/net/ib/TestRDMA.cc:345` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/net/ib/TestRDMA.cc:360` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/net/ib/TestRDMA.cc:374` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/net/ib/TestRDMA.cc:393` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/utils/TestFaultInjection.cc:187` **exec** — `folly::CPUThreadPoolExecutor exec(1);`
- `3FS/tests/common/utils/TestFaultInjection.cc:203` **exec** — `folly::CPUThreadPoolExecutor exec(1);`
- `3FS/tests/common/utils/TestIdAllocator.cc:51` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/utils/TestIdAllocator.cc:119` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/common/utils/TestRequestContext.cc:34` **exec** — `folly::CPUThreadPoolExecutor exec(folly::Random::rand32(1) + 1);`
- `3FS/tests/common/utils/TestRequestContext.cc:56` **exec** — `folly::CPUThreadPoolExecutor exec(folly::Random::rand32(1) + 1);`
- `3FS/tests/common/utils/TestRequestContext.cc:78` **exec** — `folly::CPUThreadPoolExecutor exec(folly::Random::rand32(1, 8));`
- `3FS/tests/fuse/random_rw.py:28` **subprocess shell=True** — `output = subprocess.check_output(command, shell=True, text=True)`
- `3FS/tests/fuse/random_rw.py:28` **subprocess generic** — `output = subprocess.check_output(command, shell=True, text=True)`
- `3FS/tests/meta/components/TestGcManager.cc:158` **exec** — `folly::CPUThreadPoolExecutor exec(4);`
- `3FS/tests/meta/components/TestInodeIdAllocator.cc:67` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/meta/components/TestInodeIdAllocator.cc:91` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/meta/components/TestInodeIdAllocator.cc:118` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/meta/event/TestScan.cc:53` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/meta/store/ops/TestClose.cc:162` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/meta/store/ops/TestSync.cc:130` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `3FS/tests/meta/store/ops/TestTruncate.cc:101` **exec** — `folly::CPUThreadPoolExecutor exec(8);`
- `DeepEP/setup.py:31` **subprocess generic** — `status_output = subprocess.check_output(status_cmd).decode('ascii').strip()`
- `DeepEP/setup.py:37` **subprocess generic** — `revision = '+' + subprocess.check_output(cmd).decode('ascii').rstrip()`
- `DeepEP/csrc/kernels/bucket/all_gather.hpp:41` **compile()** — `const auto kernel = jit->compile("bucket_rdma_all_gather", std::format(R"(`
- `DeepEP/csrc/kernels/bucket/all_gather.hpp:134` **compile()** — `const auto kernel = jit->compile("bucket_hybrid_all_gather", std::format(R"(`
- `DeepEP/csrc/kernels/bucket/all_reduce.hpp:50` **compile()** — `const auto kernel = jit->compile("bucket_all_reduce", std::format(R"(`
- … 其余 417 条见 JSON

### model_loading（476 条）

- `DeepInfer/deepinfer/hugging_face/tokenizer.py:114` **from_pretrained** — `tokenizer = tokenizer_class.from_pretrained(`
- `DeepInfer/deepinfer/hugging_face/tokenizer.py:3` **AutoModel/AutoTokenizer** — ``get_hf_tokenizer` resolves the tokenizer class (checkpoint `auto_map`, native `AutoTokenizer``
- `DeepInfer/deepinfer/hugging_face/tokenizer.py:15` **AutoModel/AutoTokenizer** — `from transformers import AutoTokenizer, LlamaTokenizerFast, PreTrainedTokenizer, PreTrainedTokenizerFast`
- `DeepInfer/deepinfer/hugging_face/tokenizer.py:104` **AutoModel/AutoTokenizer** — `class_ref = tokenizer_config["auto_map"]["AutoTokenizer"][0]`
- `DeepInfer/deepinfer/hugging_face/tokenizer.py:109` **AutoModel/AutoTokenizer** — `tokenizer_class = AutoTokenizer`
- `DeepInfer/examples/_config.py:49` **snapshot_download** — `path = Path(snapshot_download(model_name))`
- `DeepInfer/tests/engine/test_flops_estimator.py:26` **trust_remote_code** — `model=model, tokenizer=model, trust_remote_code=True, load_format="auto", seed=0, max_num_seqs=512, max_model_len=32768`
- `DeepSeek-Coder/README.md:79` **from_pretrained** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:80` **from_pretrained** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:106` **from_pretrained** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:107` **from_pretrained** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:133` **from_pretrained** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-instruct", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:134` **from_pretrained** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-instruct", trust_remote_code=True, torch_dtype=torch.bfloat16)`
- `DeepSeek-Coder/README.md:182` **from_pretrained** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:183` **from_pretrained** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:367` **from_pretrained** — `tokenizer = AutoTokenizer.from_pretrained(model_name)`
- `DeepSeek-Coder/README.md:79` **trust_remote_code** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:80` **trust_remote_code** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:106` **trust_remote_code** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:107` **trust_remote_code** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:133` **trust_remote_code** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-instruct", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:134` **trust_remote_code** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-instruct", trust_remote_code=True, torch_dtype=torch.bfloat16)`
- `DeepSeek-Coder/README.md:182` **trust_remote_code** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:183` **trust_remote_code** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:345` **trust_remote_code** — `llm = LLM(model=model_name, trust_remote_code=True, gpu_memory_utilization=0.9, tensor_parallel_size=tp_size)`
- `DeepSeek-Coder/README.md:368` **trust_remote_code** — `llm = LLM(model=model_name, trust_remote_code=True, gpu_memory_utilization=0.9, tensor_parallel_size=tp_size)`
- `DeepSeek-Coder/README.md:77` **AutoModel/AutoTokenizer** — `from transformers import AutoTokenizer, AutoModelForCausalLM`
- `DeepSeek-Coder/README.md:79` **AutoModel/AutoTokenizer** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:80` **AutoModel/AutoTokenizer** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:104` **AutoModel/AutoTokenizer** — `from transformers import AutoTokenizer, AutoModelForCausalLM`
- `DeepSeek-Coder/README.md:106` **AutoModel/AutoTokenizer** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:107` **AutoModel/AutoTokenizer** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:131` **AutoModel/AutoTokenizer** — `from transformers import AutoTokenizer, AutoModelForCausalLM`
- `DeepSeek-Coder/README.md:133` **AutoModel/AutoTokenizer** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-instruct", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:134` **AutoModel/AutoTokenizer** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-instruct", trust_remote_code=True, torch_dtype=torch.bfloat16)`
- `DeepSeek-Coder/README.md:180` **AutoModel/AutoTokenizer** — `from transformers import AutoTokenizer, AutoModelForCausalLM`
- `DeepSeek-Coder/README.md:182` **AutoModel/AutoTokenizer** — `tokenizer = AutoTokenizer.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True)`
- `DeepSeek-Coder/README.md:183` **AutoModel/AutoTokenizer** — `model = AutoModelForCausalLM.from_pretrained("deepseek-ai/deepseek-coder-6.7b-base", trust_remote_code=True, torch_dtype=torch.bfloat16).cud`
- `DeepSeek-Coder/README.md:361` **AutoModel/AutoTokenizer** — `from transformers import AutoTokenizer`
- `DeepSeek-Coder/README.md:367` **AutoModel/AutoTokenizer** — `tokenizer = AutoTokenizer.from_pretrained(model_name)`
- … 其余 436 条见 JSON

### network（119 条）

- `3FS/src/common/net/Listener.cc:172` **socket listen** — `auto result = co_await co_awaitTry(socket.accept());`
- `3FS/src/common/serde/ClientContext.h:49` **socket listen** — `uint64_t uuid = net::Waiter::instance().bind(item);`
- `3FS/tests/common/folly/TestTransport.cc:96` **socket listen** — `auto ss = srv.accept(-1);`
- `3FS/tests/common/folly/TestTransport.cc:127` **socket listen** — `auto ss = srv.accept(-1);`
- `3FS/tests/common/folly/TestTransport.cc:179` **socket listen** — `auto ss = srv.accept(-1);`
- `3FS/tests/common/folly/TestTransport.cc:192` **socket listen** — `auto ss = srv.accept(-1);`
- `3FS/tests/common/folly/TestTransport.cc:212` **socket listen** — `auto ss = srv.accept(-1);`
- `3FS/tests/common/folly/TestTransport.cc:244` **socket listen** — `auto ss = srv.accept(-1);`
- `3FS/tests/common/folly/TestTransport.cc:267` **socket listen** — `co_await folly::coro::collectAll(css.accept(), Transport::newConnectedSocket(&evb, serverAddr, 0ms));`
- `3FS/tests/common/folly/TestTransport.cc:275` **socket listen** — `EXPECT_THROW(co_await co_withCancellation(cancelSource.getToken(), css.accept()), OperationCancelled);`
- `3FS/tests/common/folly/TestTransport.cc:290` **socket listen** — `auto sock = co_await css.accept();`
- `3FS/tests/common/net/TestWaiter.cc:18` **socket listen** — `auto uuid = Waiter::instance().bind(item);`
- `3FS/tests/common/net/TestWaiter.cc:33` **socket listen** — `auto uuid1 = Waiter::instance().bind(item1);`
- `3FS/tests/common/net/TestWaiter.cc:35` **socket listen** — `auto uuid2 = Waiter::instance().bind(item2);`
- `3FS/tests/common/net/TestWaiter.cc:53` **socket listen** — `auto uuid = Waiter::instance().bind(item);`
- `DeepEP/deep_ep/buffers/bucket.py:59` **socket listen** — `bound = signature.bind(self.buffer, *args, **kwargs)`
- `DeepEP-Ascend/deep_ep/buffers/bucket.py:59` **socket listen** — `bound = signature.bind(self.buffer, *args, **kwargs)`
- `DeepGEMM/setup.py:12` **urllib** — `import urllib.request`
- `DeepGEMM/setup.py:185` **urllib** — `with urllib.request.urlopen(wheel_url, timeout=1) as response:`
- `DeepInfer/requirements-dev.txt:18` **flask/fastapi/gradio** — `uvicorn==0.40.0`
- `DeepInfer/deepinfer/utils.py:60` **socket listen** — `s.bind(("", 0))`
- `DeepInfer/deepinfer/engine/profile_server.py:14` **flask/fastapi/gradio** — `# 注意：本模块不能用 from __future__ import annotations。FastAPI 要在运行时解析 handler 的`
- `DeepInfer/deepinfer/engine/profile_server.py:137` **flask/fastapi/gradio** — `"""绑端口并在 daemon 线程上跑 uvicorn。失败只记日志，不影响 engine。"""`
- `DeepInfer/deepinfer/engine/profile_server.py:141` **flask/fastapi/gradio** — `import uvicorn`
- `DeepInfer/deepinfer/engine/profile_server.py:154` **flask/fastapi/gradio** — `# log_config=None：别让 uvicorn 的 dictConfig 覆盖 deepinfer 自己的 logging 配置`
- `DeepInfer/deepinfer/engine/profile_server.py:155` **flask/fastapi/gradio** — `config = uvicorn.Config(app, log_config=None, access_log=False, log_level="warning")`
- `DeepInfer/deepinfer/engine/profile_server.py:156` **flask/fastapi/gradio** — `server = uvicorn.Server(config)`
- `DeepInfer/deepinfer/engine/profile_server.py:162` **flask/fastapi/gradio** — `from fastapi import FastAPI, Request`
- `DeepInfer/deepinfer/engine/profile_server.py:182` **flask/fastapi/gradio** — `app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)`
- `DeepInfer/deepinfer/model_executor/layers/tilelang_ops/prepare_verification_input.py:44` **TLS verify off** — `row_to_req=-1 (int32) and is_verify=False (bool), both shaped [total_q].`
- `DeepInfer/deepinfer/model_executor/layers/tilelang_ops/asc/fused_sample.py:226` **TLS verify off** — `verify = False if not do_reject_sampling else T.alloc_var(T.bool, is_verify[row])`
- `DeepInfer/eval/common/judge.py:254` **requests** — `response = requests.post(`
- `DeepSeek-Coder/demo/app.py:5` **flask/fastapi/gradio** — `import gradio as gr`
- `DeepSeek-Coder/demo/requirement.txt:3` **flask/fastapi/gradio** — `gradio==3.48.0`
- `DeepSeek-Math/evaluation/environment.yml:148` **flask/fastapi/gradio** — `- gradio==3.50.2`
- `DeepSeek-Math/evaluation/environment.yml:149` **flask/fastapi/gradio** — `- gradio-client==0.6.1`
- `DeepSeek-Math/evaluation/environment.yml:244` **flask/fastapi/gradio** — `- uvicorn==0.24.0.post1`
- `DeepSeek-VL/pyproject.toml:25` **flask/fastapi/gradio** — `gradio = [`
- `DeepSeek-VL/pyproject.toml:26` **flask/fastapi/gradio** — `"gradio==3.48.0",`
- `DeepSeek-VL/pyproject.toml:27` **flask/fastapi/gradio** — `"gradio-client==0.6.1",`
- … 其余 79 条见 JSON

### secrets（44 条）

- `3FS/deploy/README.md:82` **hardcoded key-ish** — `passwd = '<CH_PASSWD>'`
- `DeepSpec/eval_datasets/arena-hard-v2.jsonl:80` **hardcoded key-ish** — `{"turns": ["Доработай пожалуйста код, добавь подробное логгирование. Подготовь бота к отказоустойчивый работе 24/7. Проверь код и исправь вс`
- `DeepSpec/eval_datasets/swe-bench.jsonl:30` **hardcoded key-ish** — `{"turns": ["Problem Statement:\nadmin_views.test_multidb fails with persistent test SQLite database.\nDescription\n\t \n\t\t(last modified b`
- `awesome-deepseek-agent/docs/codex.md:78` **hardcoded key-ish** — `api_key: "sk-your-deepseek-api-key"`
- `awesome-deepseek-agent/docs/codex.zh-CN.md:78` **hardcoded key-ish** — `api_key: "sk-your-deepseek-api-key"`
- `awesome-deepseek-agent/docs/copilot_cli.md:38` **hardcoded key-ish** — `$env:COPILOT_PROVIDER_API_KEY="sk-your-deepseek-api-key"`
- `awesome-deepseek-agent/docs/copilot_cli.zh-CN.md:38` **hardcoded key-ish** — `$env:COPILOT_PROVIDER_API_KEY="sk-your-deepseek-api-key"`
- `awesome-deepseek-agent/docs/crush.md:67` **hardcoded key-ish** — `export DEEPSEEK_API_KEY="<your DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/crush.md:73` **hardcoded key-ish** — `$env:DEEPSEEK_API_KEY="<your DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/crush.zh-CN.md:67` **hardcoded key-ish** — `export DEEPSEEK_API_KEY="<你的 DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/crush.zh-CN.md:73` **hardcoded key-ish** — `$env:DEEPSEEK_API_KEY="<你的 DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/pi_mono.md:107` **hardcoded key-ish** — `export DEEPSEEK_API_KEY="<your DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/pi_mono.md:113` **hardcoded key-ish** — `$env:DEEPSEEK_API_KEY="<your DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/pi_mono.zh-CN.md:107` **hardcoded key-ish** — `export DEEPSEEK_API_KEY="<你的 DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/pi_mono.zh-CN.md:113` **hardcoded key-ish** — `$env:DEEPSEEK_API_KEY="<你的 DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/workbuddy.md:90` **hardcoded key-ish** — `$env:DEEPSEEK_API_KEY="<your DeepSeek API Key>"`
- `awesome-deepseek-agent/docs/workbuddy.zh-CN.md:90` **hardcoded key-ish** — `$env:DEEPSEEK_API_KEY="<your DeepSeek API Key>"`
- `awesome-deepseek-integration/docs/agentUniverse/README.md:25` **hardcoded key-ish** — `DEEPSEEK_API_KEY="sk-******"`
- `awesome-deepseek-integration/docs/agentUniverse/README_cn.md:27` **hardcoded key-ish** — `DEEPSEEK_API_KEY="sk-******"`
- `awesome-deepseek-integration/docs/agentUniverse/README_ja.md:25` **hardcoded key-ish** — `DEEPSEEK_API_KEY="sk-******"`
- `awesome-deepseek-integration/docs/codecompanion.nvim/README.md:39` **hardcoded key-ish** — `api_key = "YOUR_API_KEY",`
- `awesome-deepseek-integration/docs/codecompanion.nvim/README.md:75` **hardcoded key-ish** — `api_key = "YOUR_API_KEY",`
- `awesome-deepseek-integration/docs/codecompanion.nvim/README_cn.md:39` **hardcoded key-ish** — `api_key = "YOUR_API_KEY",`
- `awesome-deepseek-integration/docs/codecompanion.nvim/README_cn.md:75` **hardcoded key-ish** — `api_key = "YOUR_API_KEY",`
- `awesome-deepseek-integration/docs/huixiangdou/README.md:44` **hardcoded key-ish** — `remote_api_key = "YOUR-API-KEY"`
- `awesome-deepseek-integration/docs/huixiangdou/README_cn.md:51` **hardcoded key-ish** — `remote_api_key = "YOUR-API-KEY"`
- `awesome-deepseek-integration/docs/minuet-ai.nvim/README.md:156` **hardcoded key-ish** — `api_key = 'DEEPSEEK_API_KEY',`
- `awesome-deepseek-integration/docs/minuet-ai.nvim/README.md:173` **hardcoded key-ish** — `api_key = 'DEEPSEEK_API_KEY',`
- `awesome-deepseek-integration/docs/minuet-ai.nvim/README_cn.md:146` **hardcoded key-ish** — `api_key = 'DEEPSEEK_API_KEY',`
- `awesome-deepseek-integration/docs/minuet-ai.nvim/README_cn.md:163` **hardcoded key-ish** — `api_key = 'DEEPSEEK_API_KEY',`
- `chat-demo/src/i18n/en.ts:37` **hardcoded key-ish** — `changeApiKey: 'Change API Key',`
- `chat-demo/src/i18n/zh.ts:33` **hardcoded key-ish** — `changeApiKey: '更换 API Key',`
- `chat-demo/src/i18n/zh.ts:68` **hardcoded key-ish** — `replyInvalidApiKey: 'API Key 无效或已被删除，请更换后重试',`
- `chat-demo/src/services/settings.ts:23` **hardcoded key-ish** — `apiKey: 'chat-demo:api-key',`
- `dsh-libreoffice-kit/test/benchmark.test.mjs:23` **hardcoded key-ish** — `env: { ...process.env, KIT_TEST_SECRET: 'synthetic-secret', KIT_TEST_UNRELATED: 'synthetic-override',`
- `dsh-libreoffice-kit/test/benchmark.test.mjs:24` **hardcoded key-ish** — `LC_SECRET: 'synthetic-secret', NODE_OPTIONS: '--no-warnings', LANG: 'C', TZ: 'UTC' }, timeout: 10_000,`
- `dsh-libreoffice-kit/test/build-identity.test.mjs:11` **hardcoded key-ish** — `const env = buildEnvironment({ API_KEY: 'private-test-value', CFLAGS: '-O2' }, 'darwin-arm64', paths);`
- `dsh-libreoffice-kit/test/publication-privacy.test.mjs:19` **hardcoded key-ish** — `const secret = 'fixture-' + 'random-credential-value';`
- `dsh-libreoffice-kit/test/publication-privacy.test.mjs:43` **hardcoded key-ish** — `const secret = 'fixture-' + 'non-public-credential';`
- `dsh-libreoffice-kit/test/publication-privacy.test.mjs:44` **hardcoded key-ish** — `writeFileSync(file, `export API_KEY='${secret}'\n`);`
- … 其余 4 条见 JSON

### infra（55 条）

- `3FS/dockerfile/dev.dockerfile:50` **curl pipe sh** — `RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh -s -- -y`
- `3FS/dockerfile/dev.ubuntu2004.dockerfile:57` **curl pipe sh** — `RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh -s -- -y`
- `3FS/tests/fuse/test_trash.sh:68` **sudo** — `sudo rm -rf ${MOUNT1}/trash`
- `3FS/tests/fuse/test_trash.sh:73` **sudo** — `sudo mkdir ${MOUNT1}/trash`
- `3FS/tests/fuse/test_trash.sh:74` **sudo** — `sudo mkdir -p ${MOUNT1}/trash/`id -un``
- `3FS/tests/fuse/test_trash.sh:75` **sudo** — `sudo chown ${UID}:${UID} ${MOUNT1}/trash/`id -un``
- `3FS/tests/fuse/test_trash.sh:83` **sudo** — `sudo mkdir -p ${MOUNT1}/trash/`id -un`/noperm-20240801_1200-20240801_1300/data-{1..20}`
- `3FS/tests/fuse/test_trash.sh:86` **sudo** — `sudo mkdir ${MOUNT1}/trash/user-root`
- `3FS/tests/fuse/test_trash.sh:87` **sudo** — `sudo mkdir -p ${MOUNT1}/trash/user-root/1d-20240801_1200-20240801_1300/data`
- `3FS/tests/fuse/test_trash.sh:89` **sudo** — `sudo mkdir ${MOUNT1}/trash/user-1000`
- `3FS/tests/fuse/test_trash.sh:90` **sudo** — `sudo chown 1000:1000 ${MOUNT1}/trash/user-1000`
- `3FS/tests/fuse/test_trash.sh:91` **sudo** — `sudo mkdir -p ${MOUNT1}/trash/user-1000/1d-20240801_1200-20240801_1300/data`
- `3FS/tests/fuse/test_trash.sh:92` **sudo** — `sudo mkdir -p ${MOUNT1}/trash/user-1000/1d-20240801_1200-20240801_1310/data`
- `3FS/tests/fuse/test_trash.sh:93` **sudo** — `sudo chown -R 1000:1000 ${MOUNT1}/trash/user-1000/1d-20240801_1200-20240801_1310`
- `3FS/tests/fuse/test_trash.sh:95` **sudo** — `sudo ${BINARY}/trash_cleaner --interval 0 --paths ${MOUNT1}/trash/`
- `3FS/tests/fuse/test_trash.sh:127` **sudo** — `sudo rm -rf ${MOUNT1}/root`
- `3FS/tests/fuse/test_trash.sh:128` **sudo** — `sudo mkdir ${MOUNT1}/root`
- `3FS/tests/fuse/test_trash.sh:129` **sudo** — `sudo mkdir ${MOUNT1}/root/`id -un``
- `3FS/tests/fuse/test_trash.sh:130` **sudo** — `sudo chown ${UID}:${UID} ${MOUNT1}/root/`id -un``
- `3FS/tests/fuse/test_trash.sh:175` **sudo** — `sudo chown -R 999:999 dir-otheruser`
- `3FS/tests/fuse/test_trash.sh:176` **sudo** — `sudo chmod 0777 dir-otheruser`
- `3FS/tests/main/TestMain.cc:201` **sudo** — `auto command = fmt::format("sudo gdb -batch -ex \"thread apply all bt\" -p {}", pid);`
- `DeepEP/README.md:493` **sudo** — `sudo mlxconfig -y -d mlx5_0 set PCI_ATOMIC_MODE=4`
- `DeepSeek-LLM/Makefile:49` **sudo** — `command -v go \|\| (sudo apt-get install -y golang && sudo ln -sf /usr/lib/go/bin/go /usr/bin/go)`
- `DeepSeek-VL/Makefile:49` **sudo** — `command -v go \|\| (sudo apt-get install -y golang && sudo ln -sf /usr/lib/go/bin/go /usr/bin/go)`
- `DeepSpec/eval_datasets/arena-hard-v2.jsonl:13` **sudo** — `{"turns": ["мой код имеет функцию которая выводит Newvalue, но не я вижу в этом смысла, как её убрать, пришли измененный код. например:\nPHP`
- `DeepSpec/eval_datasets/arena-hard-v2.jsonl:176` **sudo** — `{"turns": ["how to solve this with a heredoc?\n\nSC2259 (error): This redirection overrides piped input. To use both, merge or pass filename`
- `DeepSpec/eval_datasets/arena-hard-v2.jsonl:212` **sudo** — `{"turns": ["i want to use deluge theme on nixos, but i dont know how because nix/store is r-o \nhere is no /usr/lib/python3/dist-packages/de`
- `Janus/Makefile:49` **sudo** — `command -v go \|\| (sudo apt-get install -y golang && sudo ln -sf /usr/lib/go/bin/go /usr/bin/go)`
- `awesome-deepseek-agent/docs/astrbot.md:14` **curl pipe sh** — `curl -LsSf https://docs.astrbot.app/install.sh \| bash`
- `awesome-deepseek-agent/docs/astrbot.md:42` **sudo** — `sudo docker compose up -d`
- `awesome-deepseek-agent/docs/astrbot.zh-CN.md:14` **curl pipe sh** — `curl -LsSf https://docs.astrbot.app/install.sh \| bash`
- `awesome-deepseek-agent/docs/astrbot.zh-CN.md:42` **sudo** — `sudo docker compose up -d`
- `awesome-deepseek-agent/docs/hermes.md:16` **curl pipe sh** — `curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh \| bash`
- `awesome-deepseek-agent/docs/hermes.zh-CN.md:16` **curl pipe sh** — `curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh \| bash`
- `awesome-deepseek-agent/docs/openclaw.md:12` **curl pipe sh** — `curl -fsSL https://openclaw.ai/install.sh \| bash`
- `awesome-deepseek-agent/docs/openclaw.zh-CN.md:12` **curl pipe sh** — `curl -fsSL https://openclaw.ai/install.sh \| bash`
- `awesome-deepseek-agent/docs/pi_mono.md:24` **curl pipe sh** — `> curl -fsSL https://pi.dev/install.sh \| sh`
- `awesome-deepseek-agent/docs/pi_mono.zh-CN.md:24` **curl pipe sh** — `> curl -fsSL https://pi.dev/install.sh \| sh`
- `awesome-deepseek-agent/docs/qoder.md:26` **curl pipe sh** — `curl -fsSL https://qoder.com/install \| bash`
- … 其余 15 条见 JSON

### crypto（85 条）

- `3FS/tests/fuse/concurrent_rw.py:23` **random for security** — `wbuf = gen_fixed_buffer(random.randint(0, 8 << 10), i)`
- `3FS/tests/fuse/concurrent_rw.py:47` **random for security** — `wbuf = gen_fixed_buffer(random.randint(0, 8 << 10), i)`
- `3FS/tests/fuse/random_rw.py:13` **random for security** — `length = min(random.randint(1, 4 << 20), len(data) - offset)`
- `3FS/tests/fuse/random_rw.py:50` **random for security** — `offset = random.randint(0, len(data))`
- `3FS/tests/fuse/random_rw.py:51` **random for security** — `length = min(random.randint(1, 4 << 20), len(data) - offset)`
- `3FS/tests/fuse/random_rw.py:82` **random for security** — `file_size = random.randint(1, max_file_size)`
- `3FS/tests/fuse/read_after_write.py:44` **random for security** — `file_size = random.randint(1, max_file_size)`
- `DeepEP/tests/bucket/test_send_recv.py:57` **random for security** — `for _ in range(random.randint(1, num_ranks * num_ranks * 32)):`
- `DeepEP/tests/bucket/test_send_recv.py:66` **random for security** — `num_bytes = align(random.randint(alignment, args.num_bytes), alignment)`
- `DeepEP/tests/bucket/test_send_recv.py:134` **random for security** — `num_sms = random.randint(2, num_device_sms) if num_rdma_ranks > 1 and num_nvl_ranks > 1 else 0`
- `DeepEP/tests/pp/test_pp.py:26` **random for security** — `src_rank_idx = random.randint(0, num_ranks - 1)`
- `DeepEP/tests/pp/test_pp.py:27` **random for security** — `dst_rank_idx = (src_rank_idx + (1 if random.randint(0, 1) else -1)) % num_ranks`
- `DeepEP/tests/pp/test_pp.py:28` **random for security** — `st = random.randint(0, 10 ** 8)`
- `DeepEP/tests/pp/test_pp.py:29` **random for security** — `rt = st + random.randint(1, 3 * 10 ** 6)`
- `DeepEP-Ascend/tests/bucket/test_send_recv.py:52` **random for security** — `for _ in range(random.randint(1, num_ranks * num_ranks * 32)):`
- `DeepEP-Ascend/tests/bucket/test_send_recv.py:61` **random for security** — `num_bytes = align(random.randint(alignment, args.num_bytes), alignment)`
- `DeepEP-Ascend/tests/bucket/test_session.py:88` **random for security** — `op = random.choice(choices)`
- `DeepEP-Ascend/tests/bucket/test_session.py:90` **random for security** — `indices = tuple(unprocessed[-random.randint(1, num_max_gathers):])`
- `DeepEP-Ascend/tests/bucket/test_session.py:163` **random for security** — `is_inplace, is_batched = random.random() < 0.5, random.random() < 0.8`
- `DeepEP-Ascend/tests/pp/test_pp.py:23` **random for security** — `src_rank_idx = random.randint(0, num_ranks - 1)`
- `DeepEP-Ascend/tests/pp/test_pp.py:24` **random for security** — `dst_rank_idx = (src_rank_idx + (1 if random.randint(0, 1) else -1)) % num_ranks`
- `DeepEP-Ascend/tests/pp/test_pp.py:25` **random for security** — `st = random.randint(0, 10 ** 8)`
- `DeepEP-Ascend/tests/pp/test_pp.py:26` **random for security** — `rt = st + random.randint(1, 3 * 10 ** 6)`
- `DeepGEMM/tests/generators.py:267` **random for security** — `empty_ks_cpu = [0 if random.random() < 0.25 else k for k in real_ks_cpu]`
- `DeepGEMM/tests/test_mega_moe_inference.py:135` **random for security** — `num_tokens = max(0, args.num_max_tokens_per_rank - random.randint(0, args.num_max_removed_tokens)) \`
- `DeepGEMM-Ascend/tests/generators.py:242` **random for security** — `shape[dim]  += random.randint(1, 256)`
- `DeepGEMM-Ascend/tests/generators.py:243` **random for security** — `stride[dim] += random.randint(1, 256)`
- `DeepGEMM-Ascend/tests/generators.py:610` **random for security** — `empty_ks_cpu = [0 if random.random() < 0.25 else k for k in real_ks_cpu]`
- `DeepInfer/deepinfer/model_executor/layers/tilelang_ops/compress.py:404` **random for security** — `if i and random.random() < p:`
- `DeepInfer/deepinfer/model_executor/layers/tilelang_ops/compress.py:405` **random for security** — `pos = random.choice(list(end_pos))`
- `DeepInfer/deepinfer/model_executor/layers/tilelang_ops/compress.py:412` **random for security** — `state_cache_size = max(state_cache_size, compress_ratio + max_seqlen_q + random.randint(0, 5))`
- `DeepInfer/tests/distributed/test_expert_shuffle.py:50` **random for security** — `np.random.randint(0, num_experts, size=ep_size * num_local_experts - num_experts, dtype=np.int32),`
- `DeepInfer/tests/distributed/test_shm_broadcast.py:25` **random for security** — `sizes = np.random.randint(1, 10_000, n)`
- `DeepInfer/tests/distributed/test_shm_broadcast.py:28` **random for security** — `return [np.random.randint(1, 100, i) for i in sizes]`
- `DeepInfer/tests/distributed/test_shm_broadcast.py:82` **random for security** — `seed = random.randint(0, 1000)`
- `DeepInfer/tests/distributed/test_shm_broadcast.py:100` **random for security** — `time.sleep(random.random() / 1000)`
- `DeepInfer/tests/distributed/test_shm_broadcast.py:105` **random for security** — `time.sleep(random.random() / 1000)`
- `DeepInfer/tests/models/test_batch_invariant.py:85` **random for security** — `prompt_token_ids = [[random.choice(non_special_tokens) for _ in range(length)] for length in prompt_lens]`
- `DeepSeek-Coder/Evaluation/HumanEval/data/humaneval-python.jsonl:163` **md5/sha1** — `{"task_id": "Python/162", "prompt": "\ndef string_to_md5(text):\n    \"\"\"\n    Given a string 'text', return its md5 hash equivalent strin`
- `DeepSeek-Coder/Evaluation/HumanEval/data/humaneval-python.jsonl:54` **random for security** — `{"task_id": "Python/53", "prompt": "\n\ndef add(x: int, y: int):\n    \"\"\"Add two numbers x and y\n    >>> add(2, 3)\n    5\n    >>> add(5`
- … 其余 45 条见 JSON

### ml_infra（587 条）

- `3FS/CMakeLists.txt:86` **FUSE** — `add_link_options(-fuse-ld=lld)`
- `3FS/README.md:97` **FUSE** — `- [`libfuse`](https://github.com/libfuse/libfuse/releases/tag/fuse-3.16.1) 3.16.1 or newer version`
- `3FS/dockerfile/dev.centos9.dockerfile:9` **FUSE** — `&& dnf remove -y fuse \`
- `3FS/dockerfile/dev.centos9.dockerfile:12` **FUSE** — `RUN mkdir -p /tmp/fuse \`
- `3FS/dockerfile/dev.centos9.dockerfile:13` **FUSE** — `&& cd /tmp/fuse \`
- `3FS/dockerfile/dev.centos9.dockerfile:14` **FUSE** — `&& wget https://github.com/libfuse/libfuse/releases/download/fuse-3.16.2/fuse-3.16.2.tar.gz \`
- `3FS/dockerfile/dev.centos9.dockerfile:15` **FUSE** — `&& tar -zxf fuse-3.16.2.tar.gz \`
- `3FS/dockerfile/dev.centos9.dockerfile:16` **FUSE** — `&& cd fuse-3.16.2 \`
- `3FS/dockerfile/dev.centos9.dockerfile:25` **FUSE** — `&& rm -rf /tmp/fuse`
- `3FS/dockerfile/dev.dockerfile:40` **FUSE** — `ARG LIBFUSE_DOWNLOAD_URL=https://github.com/libfuse/libfuse/releases/download/fuse-${LIBFUSE_VERSION}/fuse-${LIBFUSE_VERSION}.tar.gz`
- `3FS/dockerfile/dev.dockerfile:43` **FUSE** — `cd /tmp/fuse-${LIBFUSE_VERSION}          &&\`
- `3FS/dockerfile/dev.dockerfile:47` **FUSE** — `rm -f -r /tmp/fuse-${LIBFUSE_VERSION}*`
- `3FS/dockerfile/dev.opencloudos9.dockerfile:8` **FUSE** — `&& dnf remove -y fuse \`
- `3FS/dockerfile/dev.opencloudos9.dockerfile:16` **FUSE** — `RUN mkdir -p /tmp/fuse \`
- `3FS/dockerfile/dev.opencloudos9.dockerfile:17` **FUSE** — `&& cd /tmp/fuse \`
- `3FS/dockerfile/dev.opencloudos9.dockerfile:18` **FUSE** — `&& wget https://github.com/libfuse/libfuse/releases/download/fuse-3.16.2/fuse-3.16.2.tar.gz \`
- `3FS/dockerfile/dev.opencloudos9.dockerfile:19` **FUSE** — `&& tar -zxf fuse-3.16.2.tar.gz \`
- `3FS/dockerfile/dev.opencloudos9.dockerfile:20` **FUSE** — `&& cd fuse-3.16.2 \`
- `3FS/dockerfile/dev.opencloudos9.dockerfile:29` **FUSE** — `&& rm -rf /tmp/fuse`
- `3FS/dockerfile/dev.ubuntu2004.dockerfile:47` **FUSE** — `ARG LIBFUSE_DOWNLOAD_URL=https://github.com/libfuse/libfuse/releases/download/fuse-${LIBFUSE_VERSION}/fuse-${LIBFUSE_VERSION}.tar.gz`
- `3FS/dockerfile/dev.ubuntu2004.dockerfile:50` **FUSE** — `cd /tmp/fuse-${LIBFUSE_VERSION}          &&\`
- `3FS/dockerfile/dev.ubuntu2004.dockerfile:54` **FUSE** — `rm -f -r /tmp/fuse-${LIBFUSE_VERSION}*`
- `3FS/docs/design_notes.md:290` **FUSE** — `[^1]: https://elixir.bootlin.com/linux/v5.4.284/source/fs/fuse/file.c#L1573`
- `3FS/docs/metrics.md:22` **FUSE** — `\| fuse.dirty_inodes                       \| value        \| Y \| Current number of dirty inodes \|`
- `3FS/docs/metrics.md:23` **FUSE** — `\| fuse.op                                 \| count      \| Y \| Number of client operations; instance field is the operation name \|`
- `3FS/docs/metrics.md:24` **FUSE** — `\| fuse.piov.bw                            \| count      \| Y \| Number of bytes written by the fuse client to the storage service \|`
- `3FS/docs/metrics.md:25` **FUSE** — `\| fuse.write.latency                      \| latency      \| Y \| Write operation latency \|`
- `3FS/docs/metrics.md:26` **FUSE** — `\| fuse.write.size                         \| distribution \| Y \| Write operation size \|`
- `3FS/hf3fs/fuse.py:23` **FUSE** — `import hf3fs.fuse`
- `3FS/hf3fs/fuse.py:24` **FUSE** — `hf3fs.fuse.serverPath('/hf3fs-cluster/aaa/../cpu/abc/def')`
- `3FS/hf3fs/fuse.py:40` **FUSE** — `import hf3fs.fuse`
- `3FS/hf3fs/fuse.py:41` **FUSE** — `hf3fs.fuse.mountName('/hf3fs-cluster/aaa/../cpu/abc/def')`
- `3FS/src/CMakeLists.txt:16` **FUSE** — `add_subdirectory(fuse)`
- `3FS/src/client/cli/admin/InitCluster.cc:19` **FUSE** — `#include "fuse/FuseConfig.h"`
- `3FS/src/client/cli/admin/InitCluster.cc:40` **FUSE** — `parser.add_argument("--fuse", "--fuse-config-path");`
- `3FS/src/client/cli/admin/InitCluster.cc:163` **FUSE** — `if (auto configPath = parser.present<String>("--fuse"); configPath) {`
- `3FS/src/client/cli/admin/InitCluster.cc:167` **FUSE** — `fuse::FuseConfig{},`
- `3FS/src/client/meta/MetaClient.h:317` **FUSE** — `const bool dynStripe_;  // only fuse client support dynamic stripe.`
- `3FS/src/client/trash_cleaner/src/main.rs:53` **FUSE** — `// filled in by readdir (the fuse layer returns a zeroed direntry`
- `3FS/src/client/trash_cleaner/src/main.rs:129` **FUSE** — `.expect("get ioctl version failed, should update fuse version");`
- … 其余 547 条见 JSON
