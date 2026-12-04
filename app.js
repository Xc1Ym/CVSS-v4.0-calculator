// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause

const app = Vue.createApp({
    data() {
        return {
            cvssConfigData: cvssConfig,
            maxComposedData: maxComposed,
            maxSeverityData: maxSeverity,
            expectedMetricOrder: expectedMetricOrder,
            cvssMacroVectorDetailsData: cvssMacroVectorDetails,
            severityLabels: cvssSeverityLabels,
            showDetails: false,
            cvssSelected: null,
            header_height: 0,
            lookup: cvssLookup_global,
        }
    },
    methods: {
        getEQMaxes(lookup, eq) {
            return maxComposed["eq" + eq][lookup[eq - 1]]
        },
        extractValueMetric(metric, str) {
            // 定位指标名后，跳过指标名和冒号。
            extracted = str.slice(str.indexOf(metric) + metric.length + 1)
            // 截取下一个斜杠之前的值。
            if (extracted.indexOf('/') > 0) {
                metric_val = extracted.substring(0, extracted.indexOf('/'));
            }
            else {
                // 最后一项指标后面没有斜杠。
                metric_val = extracted
            }
            return metric_val
        },
        buttonClass(isPrimary, big = false) {
            result = "btn btn-m"
            if (isPrimary) {
                result += " btn-primary"
            }
            if (!big) {
                result += " btn-sm"
            }

            return result
        },
        scoreClass(qualScore) {
            if (qualScore == "Low") {
                return "c-hand text-success"
            }
            else if (qualScore == "Medium") {
                return "c-hand text-warning"
            }
            else if (qualScore == "High") {
                return "c-hand text-error"
            }
            else if (qualScore == "Critical") {
                return "c-hand text-error text-bold"
            }
            else {
                return "c-hand text-gray"
            }
        },
        copyVector() {
            navigator.clipboard.writeText(this.vector)
            window.location.hash = this.vector
        },
        onButton(metric, value) {
            this.cvssSelected[metric] = value
            window.location.hash = this.vector
        },
        setButtonsToVector(vector) {
            this.resetSelected()
            metrics = vector.split("/")
            // 去掉地址片段中的井号和 CVSS v4.0 前缀。
            metrics.shift()

            // 先检查指标顺序与取值。
            toSelect = {}
            oi = 0
            for (index in metrics) {
                [key, value] = metrics[index].split(":")

                expected = Object.entries(this.expectedMetricOrder)[oi++]
                while (true) {
                    // 没有可匹配的剩余指标，向量无效。
                    if (expected == undefined) {
                        console.log("向量无效：指标过多、重复或顺序错误。")
                        return
                    }
                    if (key != expected[0]) {
                        // 前 11 项为必填的基本指标，不允许跳过。
                        if (oi <= 11) {
                            console.log("向量无效：缺少必填指标或指标顺序错误。")
                            return
                        }
                        // 跳过可选指标，继续查找匹配项。
                        expected = Object.entries(this.expectedMetricOrder)[oi++]
                        continue
                    }
                    break
                }
                // 指标值必须在允许的取值中，区分大小写。
                if (!expected[1].includes(value)) {
                    console.log(`向量无效：指标 ${key} 不接受值 ${value}。允许值为 ${expected[1].join("、")}。`)
                    return
                }
                if (key in this.cvssSelected) {
                    toSelect[key] = value
                }
            }

            // 通过校验后再应用指标值。
            for (key in toSelect) {
                this.cvssSelected[key] = toSelect[key]
            }
        },
        m(metric) {
            selected = this.cvssSelected[metric]

            // E 未定义时，按 E:A 计分。
            if (metric == "E" && selected == "X") {
                return "A"
            }
            // 机密性、完整性和可用性要求未定义时，按高要求计分。
            if (metric == "CR" && selected == "X") {
                return "H";
            }
            // IR:X 按 IR:H 计分。
            if (metric == "IR" && selected == "X") {
                return "H"
            }
            // AR:X 按 AR:H 计分。
            if (metric == "AR" && selected == "X") {
                return "H"
            }

            // 已设置的修正指标优先；未定义时沿用基本指标。
            if (Object.keys(this.cvssSelected).includes("M" + metric)) {
                modified_selected = this.cvssSelected["M" + metric]
                if (modified_selected != "X") {
                    return modified_selected
                }
            }

            return selected
        },
        onReset() {
            window.location.hash = ""
        },
        resetSelected() {
            this.cvssSelected = {}
            for ([metricType, metricTypeData] of Object.entries(this.cvssConfigData)) {
                for ([metricGroup, metricGroupData] of Object.entries(metricTypeData.metric_groups)) {
                    for ([metric, metricData] of Object.entries(metricGroupData)) {
                        this.cvssSelected[metricData.short] = metricData.selected
                    }
                }
            }
        },
        splitObjectEntries(object, chunkSize) {
            arr = Object.entries(object)
            res = [];
            for (let i = 0; i < arr.length; i += chunkSize) {
                chunk = arr.slice(i, i + chunkSize)
                res.push(chunk)
            }
            return res
        }
    },
    computed: {
        vector() {
            value = "CVSS:4.0"
            for (metric in this.expectedMetricOrder) {
                selected = this.cvssSelected[metric]
                if (selected != "X") {
                    value = value.concat("/" + metric + ":" + selected)
                }
            }
            return value
        },
        macroVector() {
            // EQ1: 0-AV:N and PR:N and UI:N
            //      1-(AV:N or PR:N or UI:N) and not (AV:N and PR:N and UI:N) and not AV:P
            //      2-AV:P or not(AV:N or PR:N or UI:N)

            if (this.m("AV") == "N" && this.m("PR") == "N" && this.m("UI") == "N") {
                eq1 = "0"
            }
            else if ((this.m("AV") == "N" || this.m("PR") == "N" || this.m("UI") == "N")
                && !(this.m("AV") == "N" && this.m("PR") == "N" && this.m("UI") == "N")
                && !(this.m("AV") == "P")) {
                eq1 = "1"
            }
            else if (this.m("AV") == "P"
                || !(this.m("AV") == "N" || this.m("PR") == "N" || this.m("UI") == "N")) {
                eq1 = "2"
            }

            // EQ2: 0-(AC:L and AT:N)
            //      1-(not(AC:L and AT:N))

            if (this.m("AC") == "L" && this.m("AT") == "N") {
                eq2 = "0"
            }
            else if (!(this.m("AC") == "L" && this.m("AT") == "N")) {
                eq2 = "1"
            }

            // EQ3: 0-(VC:H and VI:H)
            //      1-(not(VC:H and VI:H) and (VC:H or VI:H or VA:H))
            //      2-not (VC:H or VI:H or VA:H)
            if (this.m("VC") == "H" && this.m("VI") == "H") {
                eq3 = 0
            }
            else if (!(this.m("VC") == "H" && this.m("VI") == "H")
                && (this.m("VC") == "H" || this.m("VI") == "H" || this.m("VA") == "H")) {
                eq3 = 1
            }
            else if (!(this.m("VC") == "H" || this.m("VI") == "H" || this.m("VA") == "H")) {
                eq3 = 2
            }

            // EQ4: 0-(MSI:S or MSA:S)
            //      1-not (MSI:S or MSA:S) and (SC:H or SI:H or SA:H)
            //      2-not (MSI:S or MSA:S) and not (SC:H or SI:H or SA:H)

            if (this.m("MSI") == "S" || this.m("MSA") == "S") {
                eq4 = 0
            }
            else if (!(this.m("MSI") == "S" || this.m("MSA") == "S") &&
                (this.m("SC") == "H" || this.m("SI") == "H" || this.m("SA") == "H")) {
                eq4 = 1
            }
            else if (!(this.m("MSI") == "S" || this.m("MSA") == "S") &&
                !((this.m("SC") == "H" || this.m("SI") == "H" || this.m("SA") == "H"))) {
                eq4 = 2
            }

            // EQ5: 0-E:A
            //      1-E:P
            //      2-E:U

            if (this.m("E") == "A") {
                eq5 = 0
            }
            else if (this.m("E") == "P") {
                eq5 = 1
            }
            else if (this.m("E") == "U") {
                eq5 = 2
            }

            // EQ6: 0-(CR:H and VC:H) or (IR:H and VI:H) or (AR:H and VA:H)
            //      1-not[(CR:H and VC:H) or (IR:H and VI:H) or (AR:H and VA:H)]

            if ((this.m("CR") == "H" && this.m("VC") == "H")
                || (this.m("IR") == "H" && this.m("VI") == "H")
                || (this.m("AR") == "H" && this.m("VA") == "H")) {
                eq6 = 0
            }
            else if (!((this.m("CR") == "H" && this.m("VC") == "H")
                || (this.m("IR") == "H" && this.m("VI") == "H")
                || (this.m("AR") == "H" && this.m("VA") == "H"))) {
                eq6 = 1
            }

            return eq1 + eq2 + eq3 + eq4 + eq5 + eq6
        },
        score() {
            // 各指标取值对应的严重程度距离，用来选取同一宏向量中的最高严重程度向量。
            AV_levels = { "N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3 }
            PR_levels = { "N": 0.0, "L": 0.1, "H": 0.2 }
            UI_levels = { "N": 0.0, "P": 0.1, "A": 0.2 }

            AC_levels = { 'L': 0.0, 'H': 0.1 }
            AT_levels = { 'N': 0.0, 'P': 0.1 }

            VC_levels = { 'H': 0.0, 'L': 0.1, 'N': 0.2 }
            VI_levels = { 'H': 0.0, 'L': 0.1, 'N': 0.2 }
            VA_levels = { 'H': 0.0, 'L': 0.1, 'N': 0.2 }

            SC_levels = { 'H': 0.1, 'L': 0.2, 'N': 0.3 }
            SI_levels = { 'S': 0.0, 'H': 0.1, 'L': 0.2, 'N': 0.3 }
            SA_levels = { 'S': 0.0, 'H': 0.1, 'L': 0.2, 'N': 0.3 }

            CR_levels = { 'H': 0.0, 'M': 0.1, 'L': 0.2 }
            IR_levels = { 'H': 0.0, 'M': 0.1, 'L': 0.2 }
            AR_levels = { 'H': 0.0, 'M': 0.1, 'L': 0.2 }

            E_levels = { 'U': 0.2, 'P': 0.1, 'A': 0 }



            macroVector = this.macroVector

            // 两类系统均不受影响时，直接返回零分。
            if (["VC", "VI", "VA", "SC", "SI", "SA"].every((metric) => this.m(metric) == "N")) {
                return 0.0
            }
            value = this.lookup[macroVector]

            // 1a. 对每个等价类，取当前宏向量与下一级宏向量的分差。
            // 没有下一级时，分差为 NaN，后续计算会跳过它。
            eq1_val = parseInt(macroVector[0])
            eq2_val = parseInt(macroVector[1])
            eq3_val = parseInt(macroVector[2])
            eq4_val = parseInt(macroVector[3])
            eq5_val = parseInt(macroVector[4])
            eq6_val = parseInt(macroVector[5])

            // 构造候选的下一级宏向量。
            eq1_next_lower_macro = "".concat(eq1_val + 1, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val)
            eq2_next_lower_macro = "".concat(eq1_val, eq2_val + 1, eq3_val, eq4_val, eq5_val, eq6_val)

            // EQ3 与 EQ6 联合计算。
            if (eq3 == 1 && eq6 == 1) {
                // 11 --> 21
                eq3eq6_next_lower_macro = "".concat(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val)
            }
            else if (eq3 == 0 && eq6 == 1) {
                // 01 --> 11
                eq3eq6_next_lower_macro = "".concat(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val)
            }
            else if (eq3 == 1 && eq6 == 0) {
                // 10 --> 11
                eq3eq6_next_lower_macro = "".concat(eq1_val, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val + 1)
            }
            else if (eq3 == 0 && eq6 == 0) {
                // 00 --> 01
                // 00 --> 10
                eq3eq6_next_lower_macro_left = "".concat(eq1_val, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val + 1)
                eq3eq6_next_lower_macro_right = "".concat(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val)
            }
            else {
                // 21 → 32（无此分组）
                eq3eq6_next_lower_macro = "".concat(eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val + 1)
            }


            eq4_next_lower_macro = "".concat(eq1_val, eq2_val, eq3_val, eq4_val + 1, eq5_val, eq6_val)
            eq5_next_lower_macro = "".concat(eq1_val, eq2_val, eq3_val, eq4_val, eq5_val + 1, eq6_val)


            // 查出下一级宏向量的评分；查不到的项会在计算分差时得到 NaN。
            score_eq1_next_lower_macro = this.lookup[eq1_next_lower_macro]
            score_eq2_next_lower_macro = this.lookup[eq2_next_lower_macro]

            if (eq3 == 0 && eq6 == 0) {
                // 有两条路径时，取分数较高的一条。
                score_eq3eq6_next_lower_macro_left = this.lookup[eq3eq6_next_lower_macro_left]
                score_eq3eq6_next_lower_macro_right = this.lookup[eq3eq6_next_lower_macro_right]

                if (score_eq3eq6_next_lower_macro_left > score_eq3eq6_next_lower_macro_right) {
                    score_eq3eq6_next_lower_macro = score_eq3eq6_next_lower_macro_left
                }
                else {
                    score_eq3eq6_next_lower_macro = score_eq3eq6_next_lower_macro_right
                }
            }
            else {
                score_eq3eq6_next_lower_macro = this.lookup[eq3eq6_next_lower_macro]
            }


            score_eq4_next_lower_macro = this.lookup[eq4_next_lower_macro]
            score_eq5_next_lower_macro = this.lookup[eq5_next_lower_macro]

            // 1b. 计算待评分向量与同一宏向量中最高严重程度向量的距离。
            eq1_maxes = this.getEQMaxes(macroVector, 1)
            eq2_maxes = this.getEQMaxes(macroVector, 2)
            eq3_eq6_maxes = this.getEQMaxes(macroVector, 3)[macroVector[5]]
            eq4_maxes = this.getEQMaxes(macroVector, 4)
            eq5_maxes = this.getEQMaxes(macroVector, 5)

            // 组合各等价类的最高严重程度向量。
            max_vectors = []
            for (eq1_max of eq1_maxes) {
                for (eq2_max of eq2_maxes) {
                    for (eq3_eq6_max of eq3_eq6_maxes) {
                        for (eq4_max of eq4_maxes) {
                            for (eq5max of eq5_maxes) {
                                max_vectors.push(eq1_max + eq2_max + eq3_eq6_max + eq4_max + eq5max)
                            }
                        }
                    }
                }
            }

            // 找到一个在每项指标上都至少与待评分向量同样严重的候选。
            for (let i = 0; i < max_vectors.length; i++) {
                max_vector = max_vectors[i]
                severity_distance_AV = AV_levels[this.m("AV")] - AV_levels[this.extractValueMetric("AV", max_vector)]
                severity_distance_PR = PR_levels[this.m("PR")] - PR_levels[this.extractValueMetric("PR", max_vector)]
                severity_distance_UI = UI_levels[this.m("UI")] - UI_levels[this.extractValueMetric("UI", max_vector)]

                severity_distance_AC = AC_levels[this.m("AC")] - AC_levels[this.extractValueMetric("AC", max_vector)]
                severity_distance_AT = AT_levels[this.m("AT")] - AT_levels[this.extractValueMetric("AT", max_vector)]

                severity_distance_VC = VC_levels[this.m("VC")] - VC_levels[this.extractValueMetric("VC", max_vector)]
                severity_distance_VI = VI_levels[this.m("VI")] - VI_levels[this.extractValueMetric("VI", max_vector)]
                severity_distance_VA = VA_levels[this.m("VA")] - VA_levels[this.extractValueMetric("VA", max_vector)]

                severity_distance_SC = SC_levels[this.m("SC")] - SC_levels[this.extractValueMetric("SC", max_vector)]
                severity_distance_SI = SI_levels[this.m("SI")] - SI_levels[this.extractValueMetric("SI", max_vector)]
                severity_distance_SA = SA_levels[this.m("SA")] - SA_levels[this.extractValueMetric("SA", max_vector)]

                severity_distance_CR = CR_levels[this.m("CR")] - CR_levels[this.extractValueMetric("CR", max_vector)]
                severity_distance_IR = IR_levels[this.m("IR")] - IR_levels[this.extractValueMetric("IR", max_vector)]
                severity_distance_AR = AR_levels[this.m("AR")] - AR_levels[this.extractValueMetric("AR", max_vector)]


                // 任一指标的距离为负，说明该候选不满足条件。
                if ([severity_distance_AV, severity_distance_PR, severity_distance_UI, severity_distance_AC, severity_distance_AT, severity_distance_VC, severity_distance_VI, severity_distance_VA, severity_distance_SC, severity_distance_SI, severity_distance_SA, severity_distance_CR, severity_distance_IR, severity_distance_AR].some((met) => met < 0)) {
                    continue
                }
                // 有多个符合条件的候选时，使用第一个。
                break
            }

            current_severity_distance_eq1 = severity_distance_AV + severity_distance_PR + severity_distance_UI
            current_severity_distance_eq2 = severity_distance_AC + severity_distance_AT
            current_severity_distance_eq3eq6 = severity_distance_VC + severity_distance_VI + severity_distance_VA + severity_distance_CR + severity_distance_IR + severity_distance_AR
            current_severity_distance_eq4 = severity_distance_SC + severity_distance_SI + severity_distance_SA
            current_severity_distance_eq5 = 0

            step = 0.1

            // 计算最大分差；下一级宏向量不存在时，分差为 NaN。
            available_distance_eq1 = value - score_eq1_next_lower_macro
            available_distance_eq2 = value - score_eq2_next_lower_macro
            available_distance_eq3eq6 = value - score_eq3eq6_next_lower_macro
            available_distance_eq4 = value - score_eq4_next_lower_macro
            available_distance_eq5 = value - score_eq5_next_lower_macro

            percent_to_next_eq1_severity = 0
            percent_to_next_eq2_severity = 0
            percent_to_next_eq3eq6_severity = 0
            percent_to_next_eq4_severity = 0
            percent_to_next_eq5_severity = 0

            // 只统计存在下一级宏向量的等价类。
            n_existing_lower = 0

            normalized_severity_eq1 = 0
            normalized_severity_eq2 = 0
            normalized_severity_eq3eq6 = 0
            normalized_severity_eq4 = 0
            normalized_severity_eq5 = 0

            // 将分组深度的步数换算为距离。
            maxSeverity_eq1 = this.maxSeverityData["eq1"][eq1_val] * step
            maxSeverity_eq2 = this.maxSeverityData["eq2"][eq2_val] * step
            maxSeverity_eq3eq6 = this.maxSeverityData["eq3eq6"][eq3_val][eq6_val] * step
            maxSeverity_eq4 = this.maxSeverityData["eq4"][eq4_val] * step

            // 1c. 用严重程度距离除以宏向量深度，得到距离比例。
            // 1d. 用最大分差乘以距离比例。
            if (!isNaN(available_distance_eq1)) {
                n_existing_lower = n_existing_lower + 1
                percent_to_next_eq1_severity = (current_severity_distance_eq1) / maxSeverity_eq1
                normalized_severity_eq1 = available_distance_eq1 * percent_to_next_eq1_severity
            }

            if (!isNaN(available_distance_eq2)) {
                n_existing_lower = n_existing_lower + 1
                percent_to_next_eq2_severity = (current_severity_distance_eq2) / maxSeverity_eq2
                normalized_severity_eq2 = available_distance_eq2 * percent_to_next_eq2_severity
            }

            if (!isNaN(available_distance_eq3eq6)) {
                n_existing_lower = n_existing_lower + 1
                percent_to_next_eq3eq6_severity = (current_severity_distance_eq3eq6) / maxSeverity_eq3eq6
                normalized_severity_eq3eq6 = available_distance_eq3eq6 * percent_to_next_eq3eq6_severity
            }

            if (!isNaN(available_distance_eq4)) {
                n_existing_lower = n_existing_lower + 1
                percent_to_next_eq4_severity = (current_severity_distance_eq4) / maxSeverity_eq4
                normalized_severity_eq4 = available_distance_eq4 * percent_to_next_eq4_severity
            }

            if (!isNaN(available_distance_eq5)) {
                // EQ5 的距离比例始终为零。
                n_existing_lower = n_existing_lower + 1
                percent_to_next_eq5_severity = 0
                normalized_severity_eq5 = available_distance_eq5 * percent_to_next_eq5_severity
            }

            // 2. 求各项按距离比例折算的分差的平均值。
            if (n_existing_lower == 0) {
                mean_distance = 0
            } else { // 无可用分差时不调整评分。
                mean_distance = (normalized_severity_eq1 + normalized_severity_eq2 + normalized_severity_eq3eq6 + normalized_severity_eq4 + normalized_severity_eq5) / n_existing_lower
            }

            // 3. 从宏向量对应的最高严重程度评分中减去平均分差，保留一位小数。
            value -= mean_distance;
            if (value < 0) {
                value = 0.0
            }
            if (value > 10) {
                value = 10.0
            }
            return value.toFixed(1)
        },
        qualScore() {
            if (this.score == 0) {
                return "None"
            }
            else if (this.score < 4.0) {
                return "Low"
            }
            else if (this.score < 7.0) {
                return "Medium"
            }
            else if (this.score < 9.0) {
                return "High"
            }
            else {
                return "Critical"
            }
        },
    },
    beforeMount() {
        this.resetSelected()
    },
    mounted() {
        this.setButtonsToVector(window.location.hash)
        window.addEventListener("hashchange", () => {
            this.setButtonsToVector(window.location.hash)
        })

        const resizeObserver = new ResizeObserver(() => {
            this.header_height = document.getElementById('header').clientHeight
        })

        resizeObserver.observe(document.getElementById('header'))
    }
})

app.mount("#app")
