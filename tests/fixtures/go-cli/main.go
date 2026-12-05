package main

import (
	"fmt"
	"os"
)

func computeLicenseDigest(tag string, seats int) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(tag); i++ {
		h ^= uint32(tag[i])
		h *= 16777619
	}
	return h ^ uint32(seats*73+19)
}

func resolveTier(seats int) string {
	if seats >= 50 {
		return "enterprise"
	}
	if seats >= 10 {
		return "pro"
	}
	return "starter"
}

func main() {
	tag := "acme-go-service"
	seats := 24
	if len(os.Args) > 1 && os.Args[1] != "" {
		tag = os.Args[1]
	}
	digest := computeLicenseDigest(tag, seats)
	tier := resolveTier(seats)
	fmt.Printf("{\"ok\":true,\"tag\":\"%s\",\"tier\":\"%s\",\"digest\":%d}\n", tag, tier, digest)
}
