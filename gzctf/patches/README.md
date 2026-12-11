# 本机（无 Docker）构建补丁说明

`run-native.ps1` 会在**首次构建前**自动应用这两个补丁；它们只影响本机源码树，不影响题目包。

## 1. `imagesharp-3x`（必需）

GZCTF `main` 使用 `SixLabors.ImageSharp 4.1.3`，该版本要求**商业授权**，`dotnet publish` 会因缺少许可证直接失败：

```
error : No Six Labors license found. Set $(SixLaborsLicenseKey) ...
```

补丁：把 `src/Directory.Packages.props` 里的版本降到 **3.1.12**（Apache-2.0）。
代码中只有 `BlobRepository.cs` 用到 ImageSharp（`Image.Load` / `Resize` / `SaveAs*`），3.x 与 4.x API 兼容，编译无警告通过。

## 2. `docker-optional`（无 Docker 环境必需）

`DockerProvider` 构造函数里会 `EnsureNetworkCreated()`；没有 Docker 时抛 `TimeoutException`（命名管道连接超时），
导致**任何依赖 `IContainerManager` 的 API（含题目导入）直接 500**。

补丁：把该调用包进 try/catch，失败时记一条警告并把 `_dockerAvailable` 置为 false。
效果：静态题完全可用；容器题在无 Docker 时不可启动（符合预期）。

## 应用方式

```powershell
# 手动（在源码根目录 src/ 下）
python gzctf\patches\apply_patches.py <GZCTF 源码目录>
```

补丁以“字符串替换 + 幂等检查”实现，重复执行安全。
