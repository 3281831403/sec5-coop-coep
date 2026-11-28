sec5-coop-coep
==============

协作白板在启用跨源隔离后仍被判定为已隔离：响应里只有 COOP 的 unsafe-none 与一个大小写不标准的 COEP，页面却拿到了跨源隔离能力；另一次故障里，隔离页面挂载的第三方脚本没有携带任何资源策略头却照常执行，嵌套 iframe 里的资源更是从未被检查；违规报告还会把同一个问题重复列出，错误码在同一模块里出现两种写法。契约要求：头部名称大小写不敏感，同名多值按出现顺序全部保留；判定隔离时 COOP 只接受 same-origin 或 same-origin-allow-popups，COEP 只接受 require-corp 或 credentialless，取值大小写不敏感但必须恰好各出现一次，缺任意一个头、同名头出现多次、取值为未知标记、头部为空或缺失，都必须判定为未隔离。违规报告必须给出固定的小写连字符错误码：缺失为 coop-missing 与 coep-missing，重复为 coop-duplicate 与 coep-duplicate，未知取值为 coop-invalid 与 coep-invalid，结果按字典序排序并去重。嵌入检查只对已隔离的宿主生效：跨源子资源在 require-corp 模式下必须带 CORP 且取值只能是 cross-origin，缺失记 corp-missing、取值不足记 corp-insufficient，credentialless 模式不要求 CORP，同源子资源不要求；iframe 子文档必须声明 COEP，缺失记 iframe-coep-missing、取值非法记 iframe-coep-invalid，且其模式必须与宿主一致，不一致记 iframe-coep-mode-mismatch；嵌套的进一步嵌入必须逐层递归检查，不得只看第一层。批量判定逐条独立，前一条的结论不得影响后一条。不变量：同一头部集合重复判定结果相同；报告为空当且仅当隔离成立；嵌入检查结果与输入顺序无关且已去重；批量结果与逐条调用结果完全一致。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |