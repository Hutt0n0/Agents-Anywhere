export const onboarding = {
  agents: ["Codex", "Claude Code", "DSH"],
  // The deployment supplies these; an empty value hides the matching action.
  downloadsUrl: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_DESKTOP_DOWNLOAD_URL ?? "",
  learnMoreUrl: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_LEARN_MORE_URL ?? "",
} as const

export const steps = [
  { id: "welcome", label: "认识 Agent" },
  { id: "device", label: "配置设备" },
  { id: "phone", label: "连接手机" },
  { id: "complete", label: "准备就绪" },
] as const

export type DialogKind = "phone" | "skip"

export type SlideProps = {
  onNext: () => void
}
