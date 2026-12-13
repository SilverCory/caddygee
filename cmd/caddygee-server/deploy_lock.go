package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"time"

	"cloud.google.com/go/storage"
	"google.golang.org/api/googleapi"
)

// Every instance checks a deploy against the bucket as it reads it, so two
// deploys on different instances must not interleave: each would validate
// without the other's fragment and both would be stored (SRV-06). The lock is
// an object created only if absent, which GCS guarantees only one writer wins.
const (
	deployLockObject = "caddygee-deploy.lock"
	// deployLockTTL is how old a lock must be before another instance treats
	// its holder as dead and removes it. A deploy holds it for seconds.
	deployLockTTL = 2 * time.Minute
	// deployLockWait is how long a deploy waits for another to finish.
	deployLockWait = 60 * time.Second
)

// lockBucket takes the deploy lock and returns the function that releases it.
func (s *deployServer) lockBucket(ctx context.Context) (func(), error) {
	obj := s.gcs.Bucket(s.bucket).Object(deployLockObject)
	ctx, cancel := context.WithTimeout(ctx, deployLockWait)
	defer cancel()
	for {
		w := obj.If(storage.Conditions{DoesNotExist: true}).NewWriter(ctx)
		w.ContentType = "text/plain"
		_, _ = w.Write([]byte(time.Now().UTC().Format(time.RFC3339)))
		err := w.Close()
		if err == nil {
			return s.unlockFunc(obj, w.Attrs()), nil
		}
		if !isPreconditionFailed(err) {
			return nil, fmt.Errorf("taking the deploy lock: %w", err)
		}
		// A zero creation time means it couldn't be read; wait instead of
		// removing a lock that may be live.
		if attrs, err := obj.Attrs(ctx); err == nil && !attrs.Created.IsZero() && time.Since(attrs.Created) > deployLockTTL {
			log.Printf("WARNING: removing a deploy lock taken at %s; its holder never released it", attrs.Created.UTC().Format(time.RFC3339))
			_ = obj.If(storage.Conditions{GenerationMatch: attrs.Generation}).Delete(ctx)
			continue
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for another deploy to finish: %w", ctx.Err())
		case <-time.After(200*time.Millisecond + rand.N(200*time.Millisecond)):
		}
	}
}

func (s *deployServer) unlockFunc(obj *storage.ObjectHandle, attrs *storage.ObjectAttrs) func() {
	return func() {
		// Released even when the request was cancelled, or every deploy waits
		// out the TTL.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		h := obj
		if attrs != nil && attrs.Generation != 0 {
			h = obj.If(storage.Conditions{GenerationMatch: attrs.Generation})
		}
		if err := h.Delete(ctx); err != nil && !errors.Is(err, storage.ErrObjectNotExist) && !isPreconditionFailed(err) {
			log.Printf("WARNING: releasing the deploy lock: %v", err)
		}
	}
}

func isPreconditionFailed(err error) bool {
	var gerr *googleapi.Error
	return errors.As(err, &gerr) && gerr.Code == http.StatusPreconditionFailed
}
