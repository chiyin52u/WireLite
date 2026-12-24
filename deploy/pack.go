// Pack WireLite into release/wirelite.
//
// Run from the project root:
//
//	go run deploy/pack.go
//
// On Windows, if the current shell still has GOOS=linux from an earlier
// cross build, use deploy\pack.cmd so the packer itself is built for Windows.
package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

func main() {
	if err := pack(); err != nil {
		fmt.Fprintf(os.Stderr, "pack: %v\n", err)
		os.Exit(1)
	}
}

func pack() error {
	root, err := projectRoot()
	if err != nil {
		return err
	}

	packageDir := filepath.Join(root, "release", "wirelite")
	binary := filepath.Join(packageDir, "wirelite")

	if err := os.RemoveAll(packageDir); err != nil {
		return fmt.Errorf("清理打包目录失败: %w", err)
	}
	if err := os.MkdirAll(packageDir, 0o755); err != nil {
		return fmt.Errorf("创建打包目录失败: %w", err)
	}

	npm, err := lookNpm()
	if err != nil {
		return err
	}
	webDir := filepath.Join(root, "web")
	if err := runCmd(webDir, nil, npm, "install"); err != nil {
		return err
	}
	if err := runCmd(webDir, nil, npm, "run", "build"); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(webDir, "dist", "index.html")); err != nil {
		return fmt.Errorf("前端构建结果不存在: %w", err)
	}

	goBin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("找不到 go，请先安装 Go")
	}
	buildEnv := append(os.Environ(),
		"GOTOOLCHAIN=local",
		"CGO_ENABLED=0",
		"GOOS=linux",
		"GOARCH=amd64",
	)
	if err := runCmd(root, buildEnv, goBin, "build", "-o", binary, "."); err != nil {
		return err
	}

	copies := [][2]string{
		{filepath.Join(root, "deploy", "install.sh"), filepath.Join(packageDir, "install.sh")},
		{filepath.Join(root, "deploy", "uninstall.sh"), filepath.Join(packageDir, "uninstall.sh")},
		{filepath.Join(root, "deploy", "wirelite.service"), filepath.Join(packageDir, "wirelite.service")},
		{filepath.Join(root, "deploy", "config.yaml"), filepath.Join(packageDir, "config.yaml")},
		{filepath.Join(root, "doc", "安装说明.md"), filepath.Join(packageDir, "安装说明.md")},
		{filepath.Join(root, "LICENSE"), filepath.Join(packageDir, "LICENSE")},
	}
	for _, item := range copies {
		if err := copyFile(item[0], item[1]); err != nil {
			return err
		}
		if err := normalizeText(item[1]); err != nil {
			return err
		}
	}

	fmt.Printf("packed %s\n", packageDir)
	return listPackage(packageDir)
}

func projectRoot() (string, error) {
	start, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := start
	for {
		if isProjectRoot(dir) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("找不到项目根目录，请在 WireLite 目录中执行 go run deploy/pack.go")
		}
		dir = parent
	}
}

func isProjectRoot(dir string) bool {
	for _, name := range []string{"go.mod", "main.go", filepath.Join("deploy", "install.sh")} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	return true
}

func lookNpm() (string, error) {
	names := []string{"npm"}
	if runtime.GOOS == "windows" {
		names = []string{"npm.cmd", "npm.exe", "npm"}
	}
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("找不到 npm，请先安装 Node.js")
}

func runCmd(dir string, env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if env != nil {
		cmd.Env = env
	}
	fmt.Printf("+ %s %s\n", filepath.Base(name), strings.Join(args, " "))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", filepath.Base(name), strings.Join(args, " "), err)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("读取 %s 失败: %w", src, err)
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return fmt.Errorf("读取 %s 失败: %w", src, err)
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode())
	if err != nil {
		return fmt.Errorf("写入 %s 失败: %w", dst, err)
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return fmt.Errorf("复制 %s 失败: %w", src, err)
	}
	return nil
}

func normalizeText(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return nil
}

func listPackage(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		fmt.Printf("%-20s %d\n", info.Name(), info.Size())
	}
	return nil
}
