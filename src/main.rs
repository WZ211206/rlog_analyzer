use clap::Parser;
use memmap2::MmapOptions;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::fs::File;
use std::io;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(author, version, about = "极速零拷贝并发日志分析引擎")]
struct Args {
    #[arg(short, long)]
    file: String,

    #[arg(short, long, default_value_t = 10)]
    top_n: usize,
}

fn main() -> io::Result<()> {
    let args = Args::parse();
    let start_time = Instant::now();

    // 1. 建立文件句柄并创建内存映射 (mmap)
    // 操作系统接管文件分页，直接通过指针访问磁盘数据，零系统调用开销
    let file = File::open(&args.file)?;
    let mmap = unsafe { MmapOptions::new().map(&file)? };

    // 2. 将整个文件流切分为与 CPU 逻辑核心数匹配的块 (Chunks)
    // 必须确保切片边界不会截断某一行日志
    let num_threads = rayon::current_num_threads();
    let chunks = get_safe_chunks(&mmap, num_threads * 4); 

    // 3. Map 阶段：并行零拷贝解析与局部聚合
    // 每个 chunk 由一个线程处理，使用私有的 FxHashMap，完全无锁
    let local_results: Vec<(FxHashMap<&[u8], u64>, FxHashMap<&[u8], u64>)> = chunks
        .par_iter()
        .map(|chunk| {
            let mut local_ips = FxHashMap::default();
            let mut local_status = FxHashMap::default();

            // 按照换行符 \n (0x0A) 分割字节切片
            for line in chunk.split(|&c| c == b'\n') {
                if line.is_empty() {
                    continue;
                }
                
                // 提取 IP 和 Status 字节切片 (零内存分配)
                if let Some((ip_bytes, status_bytes)) = extract_log_fields(line) {
                    *local_ips.entry(ip_bytes).or_insert(0) += 1;
                    *local_status.entry(status_bytes).or_insert(0) += 1;
                }
            }
            (local_ips, local_status)
        })
        .collect();

    // 4. Reduce 阶段：单线程合并所有局部结果
    let mut global_ips = FxHashMap::default();
    let mut global_status = FxHashMap::default();
    let mut total_lines = 0;

    for (local_ips, local_status) in local_results {
        for (ip, count) in local_ips {
            *global_ips.entry(ip).or_insert(0) += count;
            total_lines += count; // 粗略统计有效行数
        }
        for (status, count) in local_status {
            *global_status.entry(status).or_insert(0) += count;
        }
    }

    // 5. 格式化输出 (仅在最后一步才将字节转换为 UTF-8 字符串)
    print_results(total_lines, global_status, global_ips, args.top_n, start_time);

    Ok(())
}

/// 基于绝对偏移量的极速字段提取器 (替代正则表达式)
/// Nginx 格式: IP - - [Time] "Method URL Protocol" Status Bytes
#[inline(always)]
fn extract_log_fields(line: &[u8]) -> Option<(&[u8], &[u8])> {
    // 找第一个空格，前面就是 IP
    let ip_end = line.iter().position(|&c| c == b' ')?;
    let ip = &line[..ip_end];

    // 从后往前找双引号，定位 HTTP 状态码
    // e.g., ..." 200 1024
    let quote_idx = line.iter().rposition(|&c| c == b'"')?;
    
    // 边界安全检查，确保后续索引不会 panic
    if quote_idx + 5 > line.len() {
        return None;
    }
    
    // quote_idx 是 '"'
    // quote_idx + 1 是空格
    // quote_idx + 2..5 是状态码 (如 200, 404)
    if line[quote_idx + 1] != b' ' {
        return None; 
    }
    
    let status = &line[quote_idx + 2 .. quote_idx + 5];

    Some((ip, status))
}

/// 将 mmap 字节数组按换行符安全地切分成多个块
fn get_safe_chunks(data: &[u8], num_chunks: usize) -> Vec<&[u8]> {
    let mut chunks = Vec::new();
    let chunk_size = data.len() / num_chunks;
    if chunk_size == 0 {
        chunks.push(data);
        return chunks;
    }

    let mut start = 0;
    while start < data.len() {
        let mut end = start + chunk_size;
        
        if end >= data.len() {
            end = data.len();
        } else {
            // 向后寻找下一个换行符，防止将一行日志从中间截断
            while end < data.len() && data[end] != b'\n' {
                end += 1;
            }
            if end < data.len() {
                end += 1; // 包含换行符本身
            }
        }
        
        chunks.push(&data[start..end]);
        start = end;
    }
    chunks
}

fn print_results(
    total_lines: u64,
    status_counts: FxHashMap<&[u8], u64>,
    ip_counts: FxHashMap<&[u8], u64>,
    top_n: usize,
    start_time: Instant,
) {
    let duration = start_time.elapsed();
    println!("========== 极速分析报告 ==========");
    println!("处理行数: {}", total_lines);
    println!("耗时: {:.4?} 秒", duration.as_secs_f64());
    println!("------------------------------");

    println!("HTTP 状态码:");
    let mut status_vec: Vec<_> = status_counts.into_iter().collect();
    status_vec.sort_unstable_by(|a, b| a.0.cmp(b.0));
    for (status_bytes, count) in status_vec {
        let status_str = std::str::from_utf8(status_bytes).unwrap_or("ERR");
        println!("  [{}] : {}", status_str, count);
    }

    println!("------------------------------");
    println!("Top {} 访问源 IP:", top_n);
    let mut ip_vec: Vec<_> = ip_counts.into_iter().collect();
    ip_vec.sort_unstable_by(|a, b| b.1.cmp(&a.1)); // 按频率降序
    for (ip_bytes, count) in ip_vec.into_iter().take(top_n) {
        let ip_str = std::str::from_utf8(ip_bytes).unwrap_or("INVALID_IP");
        println!("  {:<15} : {} 次", ip_str, count);
    }
    println!("==============================");
}