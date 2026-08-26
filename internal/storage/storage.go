package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type Storage interface {
	Put(ctx context.Context, key string, data []byte, contentType string) (string, error) // Returns SHA-256
	Get(ctx context.Context, key string) ([]byte, error)
	Exists(ctx context.Context, key string) (bool, error)
}

type MinioStorage struct {
	client     *minio.Client
	bucketName string
}

func NewMinioStorage(endpoint, accessKey, secretKey, bucket string, useSSL bool) (*MinioStorage, error) {
	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: useSSL,
	})
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	exists, err := client.BucketExists(ctx, bucket)
	if err == nil && !exists {
		_ = client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{})
	}

	return &MinioStorage{
		client:     client,
		bucketName: bucket,
	}, nil
}

func (s *MinioStorage) Put(ctx context.Context, key string, data []byte, contentType string) (string, error) {
	hash := sha256.Sum256(data)
	checksum := hex.EncodeToString(hash[:])

	reader := bytes.NewReader(data)
	_, err := s.client.PutObject(ctx, s.bucketName, key, reader, int64(len(data)), minio.PutObjectOptions{
		ContentType: contentType,
		UserMetadata: map[string]string{
			"sha256": checksum,
		},
	})
	if err != nil {
		return "", err
	}

	return checksum, nil
}

func (s *MinioStorage) Get(ctx context.Context, key string) ([]byte, error) {
	obj, err := s.client.GetObject(ctx, s.bucketName, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	defer obj.Close()

	return io.ReadAll(obj)
}

func (s *MinioStorage) Exists(ctx context.Context, key string) (bool, error) {
	_, err := s.client.StatObject(ctx, s.bucketName, key, minio.StatObjectOptions{})
	if err != nil {
		return false, nil
	}
	return true, nil
}

type LocalFileStorage struct {
	baseDir string
}

func NewLocalStorage(baseDir string) *LocalFileStorage {
	_ = os.MkdirAll(baseDir, 0755)
	return &LocalFileStorage{baseDir: baseDir}
}

func (s *LocalFileStorage) Put(ctx context.Context, key string, data []byte, contentType string) (string, error) {
	hash := sha256.Sum256(data)
	checksum := hex.EncodeToString(hash[:])

	fullPath := filepath.Join(s.baseDir, filepath.Clean(key))
	dir := filepath.Dir(fullPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}

	if err := os.WriteFile(fullPath, data, 0644); err != nil {
		return "", err
	}

	return checksum, nil
}

func (s *LocalFileStorage) Get(ctx context.Context, key string) ([]byte, error) {
	fullPath := filepath.Join(s.baseDir, filepath.Clean(key))
	return os.ReadFile(fullPath)
}

func (s *LocalFileStorage) Exists(ctx context.Context, key string) (bool, error) {
	fullPath := filepath.Join(s.baseDir, filepath.Clean(key))
	_, err := os.Stat(fullPath)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, fmt.Errorf("stat error: %w", err)
}
