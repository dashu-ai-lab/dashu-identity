# 存量裸 error 上抛登记（IDCA-08／D9）

本文件只登记开发线基线中 `return errors.New(...)`／`return fmt.Errorf(...)` 的裸上抛位置，
按用户「内部处理过程返回错误必须带已登记错误码与可安全展示描述」的口径属于**阻塞项**，
不是通过、联签或放行证据；本变更新增／修改代码由 `scripts/check_coded_errors.py` 严格禁止裸上抛。

- 已登记六位码 23 个；存量裸上抛 0 处；收敛责任域：Identity／契约联签方。
- 收敛方式：按登记码用 `specconst.Fail`／`Wrap` 构造层间错误并保留原因链，传输层只做取码映射。
- 复验：`python3 scripts/check_coded_errors.py`。

## 逐行登记

