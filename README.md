# comwechat-dbkeyprobe

独立 sidecar 工程，用于在微信 `3.7.0.30` 进程内搜索数据库密钥，并把结果写回账号目录下的 `Msg/db_key.json`。

仓库产物：

- `./build/DbKeyProbe.dll`
- `./build/DbKeyProbeInjector.exe`

仓库文件：

- `./comwechat-dbkeyprobe.sln`
- `./Makefile`
- `./Dockerfile.builder`
- `./build.sh`
- `./wxprobe.py`

## 自动化编译

1. 主机安装 Docker
2. 在仓库根目录执行 `./build.sh`
3. 首次执行会构建 Debian + `mingw-w64` builder 镜像
4. 产物会自动写入 `./build/`

重建 builder 镜像：

1. 在仓库根目录执行 `./build.sh --rebuild-image`

## 本地直接交叉编译

1. 主机安装 `mingw-w64`
2. 在仓库根目录执行 `make release`

## Visual Studio 编译

1. 用 Visual Studio 2019 或更新版本打开 `./comwechat-dbkeyprobe.sln`
2. 选择 `Win32`
3. 编译 `Release`

## wxprobe.py

`./wxprobe.py` 用于把构建好的探针注入运行中的 `comwechat*` 容器，并刷新本地索引文件。

依赖：

- 已运行的 `comwechat*` Docker 容器
- 容器内可用的 `wine`
- `type=32` API 可返回数据库句柄
- 已完成一次 `./build.sh`

用法：

```bash
python3 ./wxprobe.py
python3 ./wxprobe.py --prefix comwechat --wait-ms 15000
```

输出：

- 容器内账号目录下的 `Msg/db_key.json`
- 仓库内的 `./.wxprobe/catalog.json`

`catalog.json` 中每个容器条目包含：

- `db_key_json`
- `key`
- `host_msg_dir`
- `handle_databases`
- `disk_databases`

`handle_databases` 记录当前账号可获取的数据库句柄，`disk_databases` 记录当前账号目录下实际存在的 `.db` 文件。
