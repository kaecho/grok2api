package conversation

import "strings"

func chatResponse(value parsedResponse) map[string]any {
	message := map[string]any{"role": "assistant", "content": value.Text}
	if value.Reasoning != "" {
		message["reasoning_content"] = value.Reasoning
	}
	if len(value.Calls) > 0 {
		if value.Text == "" {
			message["content"] = nil
		}
		calls := make([]any, 0, len(value.Calls))
		for _, call := range value.Calls {
			calls = append(calls, map[string]any{
				"id": call.CallID, "type": "function",
				"function": map[string]any{"name": call.Name, "arguments": call.Arguments},
			})
		}
		message["tool_calls"] = calls
	}
	finishReason := chatFinishReason(len(value.Calls) > 0, value.StopSequence != "", value.Refusal != "", value.Status, value.IncompleteReason)
	if value.Refusal != "" {
		message["refusal"] = value.Refusal
	}
	if len(value.Annotations) > 0 {
		message["annotations"] = value.Annotations
	}
	id := strings.Replace(value.ID, "resp_", "chatcmpl_", 1)
	return map[string]any{
		"id": id, "object": "chat.completion", "created": value.CreatedAt, "model": value.Model,
		"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finishReason}},
		"usage":   chatUsage(value.Usage),
	}
}

func chatFinishReason(hasCalls, matchedStopSequence, refused bool, status, incompleteReason string) string {
	if hasCalls {
		return "tool_calls"
	}
	if matchedStopSequence {
		return "stop"
	}
	if refused {
		return "content_filter"
	}
	switch strings.ToLower(strings.TrimSpace(incompleteReason)) {
	case "content_filter":
		return "content_filter"
	case "max_output_tokens", "max_prompt_tokens", "max_time_limit":
		return "length"
	}
	if strings.EqualFold(strings.TrimSpace(status), "incomplete") {
		return "length"
	}
	return "stop"
}

func chatUsage(value responseUsage) map[string]any {
	inputTokens := max(int64(0), value.InputTokens)
	outputTokens := max(int64(0), value.OutputTokens)
	total := max(int64(0), value.TotalTokens)
	if total == 0 {
		total = inputTokens + outputTokens
	}
	cachedTokens := max(int64(0), value.InputTokensDetails.CachedTokens)
	reasoningTokens := max(int64(0), value.OutputTokensDetails.ReasoningTokens)
	usage := map[string]any{
		"prompt_tokens":             inputTokens,
		"completion_tokens":         outputTokens,
		"total_tokens":              total,
		"prompt_tokens_details":     map[string]any{"cached_tokens": cachedTokens},
		"completion_tokens_details": map[string]any{"reasoning_tokens": reasoningTokens},
	}
	appendUpstreamUsageExtensions(usage, value)
	return usage
}
