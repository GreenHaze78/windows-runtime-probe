"""Custody lifecycle for a separately reviewed process broker.
No production launch entry, permissions, or admission flags.
"""
class CleanupPending(RuntimeError):
    def __init__(self,owner):
        self.owner=owner
        super().__init__('Process/source cleanup is not independently confirmed; retain custody and retry.')

class CustodiedJob:
    def __init__(self,leases,job_factory):
        self.leases=list(leases)
        self.job=None
        self.retiring=False
        if not self.leases:raise ValueError('At least one verified source lease required')
        try:
            self.confirm()
            self.job=job_factory()
        except BaseException as failure:
            try:self.close()
            except Exception as cleanup:raise CleanupPending(self) from cleanup
            raise failure
    def confirm(self):
        if self.retiring:raise PermissionError('Retiring process/source custody')
        for lease in self.leases:lease.confirm()
    def run(self,start,timeout):
        if self.retiring or self.job is None:raise PermissionError('Job not available')
        try:
            self.confirm()
            start(self.job)
            result=self.job.await_result(self.confirm,timeout)
            if type(result) is not dict or result.get('exit')!=0 or result.get('active')!=0:
                raise RuntimeError('Process shutdown not independently confirmed')
            self.confirm()
        except BaseException as failure:
            try:self.close()
            except Exception as cleanup:raise CleanupPending(self) from cleanup
            raise failure
        try:self.close()
        except Exception as cleanup:raise CleanupPending(self) from cleanup
        return result
    def close(self):
        self.retiring=True
        # Do not close ANY source/runtime leases until the outer process tree
        # has been independently stopped and every native handle closed.
        if self.job is not None:
            self.job.close()
            self.job=None
        first=None
        for lease in reversed(tuple(self.leases)):
            try:lease.close()
            except Exception as exc:
                if first is None:first=exc
            else:self.leases.remove(lease)
        if first:raise first
