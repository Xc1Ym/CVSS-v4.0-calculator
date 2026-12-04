// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause

// 按宏向量各位的顺序解释对应的评分分组。
const cvssMacroVectorDetails = [
  {
    label: "利用门槛",
    levels: ["可通过网络利用，无需权限和用户交互", "存在部分访问、权限或交互限制", "需要物理接触，或同时受访问、权限和交互限制"],
  },
  {
    label: "利用条件",
    levels: ["复杂度低，无特定前置条件", "复杂度高，或需要满足特定前置条件"],
  },
  {
    label: "易受攻击系统",
    levels: ["机密性和完整性均为高影响", "有高影响项，但机密性和完整性并非均为高", "无高影响项"],
  },
  {
    label: "后续系统",
    levels: ["涉及人身安全", "有高影响项", "无高影响项"],
  },
  {
    label: "利用成熟度",
    levels: ["按已遭利用计分", "按已有概念验证计分", "按无已知报告计分"],
  },
  {
    label: "安全要求",
    levels: ["同一项安全要求与对应影响均为高", "没有安全要求与对应影响均为高的项目"],
  },
]

const cvssSeverityLabels = {
  None: "无影响",
  Low: "低危",
  Medium: "中危",
  High: "高危",
  Critical: "严重",
}
