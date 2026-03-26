rlog_analyzer

A high-performance, zero-copy, concurrent Nginx/Apache log analyzer written in Rust.

Architecture & Performance

This tool is designed to parse GB-level log files at speeds approaching PCIe hardware I/O limits (1.5 GB/s ~ 3 GB/s). It achieves maximum throughput by bypassing traditional system bottlenecks:

Memory-Mapped Files (mmap): Maps the file directly into virtual memory, eliminating User-Space to Kernel-Space data copying overhead.

Zero-Copy Parsing: Operates entirely on &[u8] byte slices. Zero heap allocations (String) occur during the core parsing loop.

Lock-Free Map-Reduce: Distributes chunks of the mmap file to a CPU-bound thread pool (via rayon). Each thread maintains a thread-local hash map to eliminate lock contention, merging results only at the final step.

Vectorized Indexing: Replaces expensive Regex state machines with highly optimized byte-level reverse scanning for field extraction.

FxHash Engine: Uses rustc-hash instead of standard SipHash for non-cryptographic, extreme-speed hash routing.

Installation

Ensure you have the Rust toolchain installed.

git clone [https://github.com/YOUR_USERNAME/rlog_analyzer.git](https://github.com/YOUR_USERNAME/rlog_analyzer.git)
cd rlog_analyzer

# Release mode is strictly required. 
# Debug mode will be 10x slower due to bounds checking and unoptimized symbols.
cargo build --release


Usage

./target/release/rlog_analyzer [OPTIONS] --file <FILE>


Options

-f, --file <FILE>: Path to the target log file.

-t, --top-n <TOP_N>: Number of top source IP addresses to display (Default: 10).

-h, --help: Print help information.

-V, --version: Print version information.

Example

./target/release/rlog_analyzer --file /var/log/nginx/access.log --top-n 5


Output:

========== 极速分析报告 ==========
处理行数: 1000000
耗时: 0.0842 秒
------------------------------
HTTP 状态码:
  [200] : 950000
  [404] : 45000
  [500] : 5000
------------------------------
Top 5 访问源 IP:
  192.168.1.104   : 14205 次
  10.0.0.5        : 9841 次
  172.16.0.2      : 8432 次
  192.168.1.200   : 7120 次
  10.0.0.12       : 6954 次
==============================


License

MIT License
