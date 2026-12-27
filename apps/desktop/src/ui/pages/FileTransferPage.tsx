import { useEffect, useState } from "react";
import {
  ArrowDownToLine,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  File,
  FileText,
  Folder,
  Pause,
  Play,
  Search,
  Upload,
  X,
} from "lucide-react";
import { LOCAL_MOCK_FILES, REMOTE_MOCK_FILES, INITIAL_TRANSFER_TASKS } from "../mockData";
import { IconButton } from "../OsIcon";
import type { AppNavActions, MockDevice, MockFileEntry, MockTransferTask } from "../types";

const subfiles: Record<string, MockFileEntry[]> = {
  项目资料: [{ id: "a", type: "file", name: "开发计划.md", size: "12 KB", modified: "今天 09:45" }],
  设计归档: [{ id: "b", type: "file", name: "图标.sketch", size: "2.8 MB", modified: "昨天 14:20" }],
  Builds: [{ id: "c", type: "file", name: "LinkPulse.zip", size: "16 MB", modified: "昨天 21:05" }],
};

function BrowserPane({
  name,
  files,
  path,
  select,
  selected,
  changePath,
  transfer,
}: {
  name: string;
  files: MockFileEntry[];
  path: string;
  select: (f?: MockFileEntry) => void;
  selected?: MockFileEntry;
  changePath: (p: string) => void;
  transfer: (f: MockFileEntry) => void;
}) {
  const [filter, setFilter] = useState("");
  const visible = files.filter((f) => f.name.toLowerCase().includes(filter.toLowerCase()));
  function go(p: string) {
    changePath(p);
    select();
    setFilter("");
  }
  return (
    <section className="browser-pane">
      <div className="between">
        <b className="truncate">{name}</b>
        <label>
          <Search size={13} />
          <input
            value={filter}
            placeholder="筛选"
            onChange={(e) => {
              setFilter(e.target.value);
              select();
            }}
          />
        </label>
      </div>
      <div className="path">
        <IconButton title="上一级" disabled={!path} icon={ArrowUp} onClick={() => go("")} />
        桌面 {path && " / " + path}
      </div>
      <div className="file-row">
        <span>名称</span>
        <span>大小</span>
        <span>修改时间</span>
      </div>
      {visible.map((f) => {
        const Icon = f.type === "folder" ? Folder : f.name.endsWith(".pdf") ? FileText : File;
        return (
          <button
            key={f.name}
            className="file-row"
            aria-pressed={selected?.name === f.name}
            onClick={() => select(f)}
            onDoubleClick={() => (f.type === "folder" ? go(f.name) : transfer(f))}
            onKeyDown={(e) => {
              if (e.key === "Enter" && f.type === "folder") go(f.name);
            }}
          >
            <span>
              <Icon size={16} fill={f.type === "folder" ? "#57bffa" : "none"} />
              <span className="truncate">{f.name}</span>
            </span>
            <span>{f.size}</span>
            <span>{f.modified}</span>
          </button>
        );
      })}
      {!visible.length && <p className="empty">未找到文件</p>}
    </section>
  );
}

type Task = MockTransferTask & { destination?: string; entry?: MockFileEntry };
export default function FileTransferPage({ device }: { device: MockDevice; nav: AppNavActions }) {
  const [paths, setPaths] = useState(["", ""]);
  const [selected, setSelected] = useState<(MockFileEntry | undefined)[]>([]);
  const [tasks, setTasks] = useState<Task[]>(INITIAL_TRANSFER_TASKS);
  const [copies, setCopies] = useState<Record<string, MockFileEntry[]>>({});
  const active = tasks.some((t) => t.status === "transferring");
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(
      () =>
        setTasks((list) =>
          list.map((t) => {
            if (t.status !== "transferring") return t;
            const progress = Math.min(100, t.progress + 4);
            return { ...t, progress, status: progress === 100 ? "done" : "transferring" };
          }),
        ),
      400,
    );
    return () => window.clearInterval(timer);
  }, [active]);
  useEffect(() => {
    const done = tasks.filter((t) => t.status === "done" && t.entry && t.destination);
    if (!done.length) return;
    setCopies((prev) => {
      const next = { ...prev };
      for (const { entry, destination } of done) {
        const list = next[destination!] ?? [];
        if (!list.includes(entry!)) next[destination!] = [...list, entry!];
      }
      return next;
    });
  }, [tasks]);
  function enqueue(i: number, f = selected[i]) {
    if (!f) return;
    setTasks((prev) => [
      {
        id: crypto.randomUUID(),
        fileName: f.name,
        entry: f,
        destination: 1 - i + paths[1 - i],
        direction: i ? "download" : "upload",
        progress: 0,
        speed: "8.6 MB/s",
        size: f.size,
        status: "transferring",
      },
      ...prev,
    ]);
  }
  function pane(i: number) {
    const list = paths[i] ? (subfiles[paths[i]] ?? []) : i ? REMOTE_MOCK_FILES : LOCAL_MOCK_FILES;
    const files = Array.from(
      new Map([...list, ...(copies[i + paths[i]] ?? [])].map((f) => [f.name, f])).values(),
    );
    return (
      <BrowserPane
        name={i ? device.name : "本机"}
        files={files}
        path={paths[i]}
        selected={selected[i]}
        select={(f) => setSelected((prev) => (i ? [prev[0], f] : [f, prev[1]]))}
        changePath={(p) => setPaths((prev) => prev.map((v, j) => (i === j ? p : v)))}
        transfer={(f) => enqueue(i, f)}
      />
    );
  }
  return (
    <div className="page tools">
      <div className="browsers">
        {pane(0)}
        <div className="transfer-buttons">
          <IconButton
            title="发送"
            icon={ArrowRight}
            disabled={!selected[0]}
            onClick={() => enqueue(0)}
          />
          <IconButton title="接收" icon={ArrowLeft} disabled={!selected[1]} onClick={() => enqueue(1)} />
        </div>
        {pane(1)}
      </div>
      <div className="section-line between">
        <h2>传输队列　{tasks.length}</h2>
        <button className="link" onClick={() => setTasks(tasks.filter((t) => t.status !== "done"))}>
          清除已完成
        </button>
      </div>
      <div className="grouped">
        {!tasks.length && <p className="empty">暂无传输任务</p>}
        {tasks.map((t) => (
          <div className="task" key={t.id}>
            {t.direction === "upload" ? <Upload size={15} /> : <ArrowDownToLine size={15} />}
            <span className="truncate">{t.fileName}</span>
            <small>{t.size}</small>
            <progress value={t.progress} max="100" />
            <small>{t.progress}%</small>
            <span>{t.status === "done" ? "已完成" : t.status === "paused" ? "已暂停" : t.speed}</span>
            <span>
              {t.status !== "done" && (
                <IconButton
                  title={t.status === "paused" ? "继续" : "暂停"}
                  icon={t.status === "paused" ? Play : Pause}
                  onClick={() =>
                    setTasks(
                      tasks.map((x) =>
                        x === t
                          ? { ...x, status: x.status === "paused" ? "transferring" : "paused" }
                          : x,
                      ),
                    )
                  }
                />
              )}
            </span>
            <IconButton
              title="移除任务"
              icon={X}
              onClick={() => setTasks(tasks.filter((x) => x !== t))}
            />
          </div>
        ))}
      </div>
    </div>
  );
}
